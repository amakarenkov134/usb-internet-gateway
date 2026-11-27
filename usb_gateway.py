#!/usr/bin/env python3

import argparse
import fcntl
import fnmatch
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime
from uuid import uuid4


CONFIG_DIR = Path("/etc/usb-internet-gateway")
CONFIG_FILE = CONFIG_DIR / "config.json"
RULES_FILE = CONFIG_DIR / "rules.nft"
INSTALLED_SCRIPT = Path("/usr/local/sbin/usb-gateway")
SERVICE = "usb-internet-gateway.service"
SERVICE_FILE = Path("/etc/systemd/system") / SERVICE
DISPATCHER = Path("/etc/NetworkManager/dispatcher.d/90-usb-internet-gateway")
PRE_UP = DISPATCHER.parent / "pre-up.d" / DISPATCHER.name
SYSCTL_FILE = Path("/etc/sysctl.d/90-usb-internet-gateway.conf")
RESOLV_FILE = Path("/etc/resolv.conf")
BACKUP_ROOT = Path("/var/lib/usb-internet-gateway/backups")
SYNC_LOCK = Path("/run/usb-internet-gateway-wan.lock")
TABLE = "usb_gateway"
ROLLBACK_SECONDS = 300
OWNED_FILES = (
    CONFIG_FILE, RULES_FILE, INSTALLED_SCRIPT, SERVICE_FILE,
    DISPATCHER, PRE_UP, SYSCTL_FILE, RESOLV_FILE,
)
ENVIRONMENT = dict(os.environ, LC_ALL="C")


class GatewayError(Exception):
    pass


def run(args, *, check=True, capture=True, timeout=30, input_text=None):
    result = subprocess.run(
        [str(arg) for arg in args],
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.STDOUT if capture else None,
        input=input_text,
        env=ENVIRONMENT,
        timeout=timeout,
    )
    if check and result.returncode:
        detail = (result.stdout or "").strip()
        raise GatewayError(f"Ошибка {args[0]} (код {result.returncode}): {detail}")
    return result


def nm_value(field, scope, identifier):
    return run([
        "nmcli", "--escape", "no", "-g", field,
        scope, "show", identifier,
    ]).stdout.strip()


def active_connections():
    output = run([
        "nmcli", "--escape", "no", "-t", "-f", "UUID,DEVICE",
        "connection", "show", "--active",
    ]).stdout
    return [line.split(":", 1) for line in output.splitlines() if ":" in line]


def usb_parent(path):
    path = path.resolve()
    for parent in (path, *path.parents):
        if (parent / "idVendor").is_file() and (parent / "idProduct").is_file():
            return parent
    return None


def devices():
    output = run([
        "nmcli", "--escape", "no", "-t", "-f", "DEVICE,TYPE,STATE",
        "device", "status",
    ]).stdout
    result = []
    for line in output.splitlines():
        name, kind, state = line.split(":", 2)
        if kind not in ("ethernet", "gsm"):
            continue
        if kind == "ethernet" and not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", name):
            continue
        physical = Path("/sys/class/net") / name / "device"
        result.append({
            "name": name,
            "type": kind,
            "state": state,
            "physical": physical.exists(),
            "usb": physical.exists() and usb_parent(physical) is not None,
        })
    return result


def ipv4_networks(interface):
    result = run(["ip", "-j", "-4", "address", "show", "dev", interface], check=False)
    if result.returncode:
        return []
    return [
        ipaddress.ip_interface(f"{address['local']}/{address['prefixlen']}")
        for device in json.loads(result.stdout)
        for address in device.get("addr_info", [])
        if address.get("scope") == "global"
    ]


def atomic_write(path, content, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(content)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def write_json(path, data):
    atomic_write(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def load_config():
    if not CONFIG_FILE.is_file():
        raise GatewayError("Шлюз ещё не настроен. Запустите configure.")
    return json.loads(CONFIG_FILE.read_text())


def service_state(unit):
    enabled = run(["systemctl", "is-enabled", unit], check=False).stdout.strip()
    if enabled not in (
        "enabled", "enabled-runtime", "disabled", "static", "indirect", "alias",
        "masked", "masked-runtime", "generated", "transient", "linked", "linked-runtime",
    ):
        enabled = "not-found"
    return {
        "enabled": enabled,
        "active": run(["systemctl", "is-active", "--quiet", unit], check=False).returncode == 0,
    }


def ask(prompt, default=""):
    suffix = f" [{default}]" if default != "" else ""
    value = input(f"{prompt}{suffix}: ").strip()
    return value or str(default)


def yes_no(prompt, default=False):
    while True:
        value = ask(prompt, "да" if default else "нет").lower()
        if value in ("да", "д", "yes", "y"):
            return True
        if value in ("нет", "н", "no", "n"):
            return False
        print("Введите да или нет.")


def choose(prompt, choices, default=0):
    print(f"\n{prompt}")
    for index, label in enumerate(choices, 1):
        print(f"  {index}. {label}")
    while True:
        value = ask("Номер", default + 1)
        if value.isdecimal() and 1 <= int(value) <= len(choices):
            return int(value) - 1
        print("Выберите номер из списка.")


def require_tools():
    packages = {
        "nmcli": "network-manager", "nft": "nftables", "ip": "iproute2",
        "sysctl": "procps", "systemctl": "systemd", "systemd-run": "systemd",
        "ping": "iputils-ping", "getent": "libc-bin",
    }
    missing = sorted({package for tool, package in packages.items() if not shutil.which(tool)})
    if missing:
        raise GatewayError("Не хватает зависимостей. Для Debian/Ubuntu: sudo apt install " + " ".join(missing))
    if not Path("/run/systemd/system").is_dir():
        raise GatewayError("Требуется система с systemd.")
    if not service_state("NetworkManager.service")["active"]:
        raise GatewayError("NetworkManager должен быть установлен и запущен до настройки.")
    version = re.search(r"(\d+)\.(\d+)", run(["nmcli", "--version"]).stdout)
    if not version or tuple(map(int, version.groups())) < (1, 26):
        raise GatewayError("Требуется NetworkManager 1.26 или новее.")


def choose_gsm(previous):
    if not shutil.which("mmcli") or not service_state("ModemManager.service")["active"]:
        raise GatewayError("Для сотового модема установите и запустите modemmanager; затем повторите настройку.")
    modems = []
    for device in devices():
        if device["type"] != "gsm":
            continue
        udi = nm_value("GENERAL.UDI", "device", device["name"])
        info = json.loads(run(["mmcli", "-m", udi, "--output-json"]).stdout)["modem"]["generic"]
        if not usb_parent(Path(info["device"])):
            continue
        modems.append({
            "name": device["name"],
            "id": info["device-identifier"],
            "model": info.get("model", device["name"]),
        })
    if not modems:
        raise GatewayError("USB-модем ModemManager не обнаружен. Подключите модем и повторите настройку.")
    selected = modems[choose("Выберите USB-модем", [f"{item['name']} — {item['model']}" for item in modems])]
    while True:
        apn = ask("APN оператора", previous.get("gsm_apn", "")).lower()
        if re.fullmatch(r"[a-z0-9.-]+", apn):
            break
        print("Нужен APN оператора: латинские буквы, цифры, точки и дефисы.")
    return {
        "gsm_uuid": previous.get("gsm_uuid") or str(uuid4()),
        "gsm_device_id": selected["id"],
        "gsm_device": selected["name"],
        "gsm_apn": apn,
        "gsm_username": ask("Пользователь APN, если требуется", previous.get("gsm_username", "")),
    }


def wizard():
    previous = json.loads(CONFIG_FILE.read_text()) if CONFIG_FILE.is_file() else {}
    if previous.get("pending_backup"):
        raise GatewayError("Предыдущая настройка ожидает confirm или rollback.")
    lan_devices = [device for device in devices() if device["type"] == "ethernet" and device["physical"]]
    if not lan_devices:
        raise GatewayError("NetworkManager не обнаружил физических Ethernet-интерфейсов для LAN.")
    default = next((index for index, device in enumerate(lan_devices) if not device["usb"]), 0)
    default = next((index for index, device in enumerate(lan_devices) if device["name"] == previous.get("lan_interface")), default)
    labels = []
    for device in lan_devices:
        addresses = ", ".join(map(str, ipv4_networks(device["name"]))) or "нет IPv4"
        labels.append(f"{device['name']} — {device['state']}, {addresses}" + (", USB" if device["usb"] else ""))
    lan = lan_devices[choose("Интерфейс Ethernet для клиентской сети LAN", labels, default)]["name"]
    if nm_value("GENERAL.NM-MANAGED", "device", lan) != "yes":
        raise GatewayError(f"{lan} не управляется NetworkManager. Сначала настройте его через системный сетевой менеджер.")
    while True:
        value = ask("Адрес шлюза LAN с префиксом", previous.get("lan_address", "192.168.50.1/24"))
        try:
            address = ipaddress.IPv4Interface(value)
            if address.network.prefixlen > 30 or address.network.prefixlen == 0:
                raise ValueError("для LAN нужен префикс /1…/30")
            if address.ip in (address.network.network_address, address.network.broadcast_address):
                raise ValueError("нельзя назначать адрес сети или broadcast")
            if address.ip.is_loopback or address.ip.is_multicast or address.ip.is_link_local or address.ip.is_unspecified:
                raise ValueError("этот адрес нельзя использовать для LAN")
            for device in devices():
                if device["name"] != lan and device["type"] == "ethernet":
                    for other in ipv4_networks(device["name"]):
                        if address.network.overlaps(other.network):
                            raise ValueError(f"пересечение с {device['name']}: {other.network}")
            break
        except ValueError as error:
            print(f"Некорректная сеть: {error}.")
    private = any(address.network.subnet_of(ipaddress.ip_network(network)) for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
    if not private:
        print("LAN находится вне RFC1918. Используйте её только изолированно: возможны конфликты с внешними маршрутами.")
        if not yes_no("Сохранить выбранную сеть вне RFC1918?"):
            raise GatewayError("Настройка отменена. Повторите выбор с частной сетью.")

    scope_choices = ["Любой USB-порт: телефон или модем с сетевым интерфейсом", "Выбрать один USB-порт"]
    default_scope = 0
    if previous.get("usb_path", "*usb*") != "*usb*":
        scope_choices.append("Сохранить ранее выбранный USB-порт")
        default_scope = 2
    scope = choose("USB-сеть с DHCP", scope_choices, default_scope)
    usb_path = previous["usb_path"] if scope == 2 else "*usb*"
    if scope == 1:
        candidates = [device for device in devices() if device["usb"] and device["name"] != lan]
        if not candidates:
            raise GatewayError("Для выбора порта сначала подключите USB-устройство с сетевым интерфейсом.")
        selected = candidates[choose("USB-устройство в нужном порту", [device["name"] for device in candidates])]
        path = nm_value("GENERAL.PATH", "device", selected["name"])
        if "usb" not in path or ":" not in path.rsplit("usb", 1)[-1]:
            raise GatewayError(f"Не удалось определить USB-порт интерфейса {selected['name']}.")
        usb_path = path.rsplit(":", 1)[0] + ":*"

    while True:
        dns = ask("DNS: auto или IPv4-адреса через пробел", " ".join(previous.get("dns", [])) or "auto")
        try:
            servers = [] if dns.lower() == "auto" else [str(ipaddress.IPv4Address(value)) for value in dns.split()]
            if dns.lower() != "auto" and not servers:
                raise ValueError("пустой список")
            break
        except ValueError:
            print("Укажите auto либо корректные IPv4-адреса DNS.")

    config = {
        "lan_interface": lan,
        "lan_address": str(address),
        "usb_path": usb_path,
        "dns": servers,
        "enable_ssh": yes_no("Включить автозапуск существующего SSH-сервера?", previous.get("enable_ssh", True)),
        "lan_uuid": previous.get("lan_uuid") or str(uuid4()),
        "usb_uuid": previous.get("usb_uuid") or str(uuid4()),
        "gsm_uuid": None,
        "previous_lan_profile": previous.get("previous_lan_profile"),
        "previous_lan_autoconnect": previous.get("previous_lan_autoconnect"),
    }
    if yes_no("Также настроить сотовый USB-модем через ModemManager/APN?", bool(previous.get("gsm_uuid"))):
        config.update(choose_gsm(previous))
    print("\nПлан настройки:")
    print(f"  LAN: {lan}, шлюз {address}, сеть {address.network}")
    print(f"  USB DHCP: {'любой USB-порт' if usb_path == '*usb*' else usb_path}")
    print(f"  DNS: {', '.join(servers) if servers else 'от USB-подключения'}")
    print(f"  Сотовый модем: {'APN ' + config['gsm_apn'] if config['gsm_uuid'] else 'не настраивается'}")
    print(f"  SSH: {'включить автозапуск' if config['enable_ssh'] else 'не изменять'}")
    print("  Клиентам LAN назначаются статические адреса; DHCP-сервер LAN не создаётся.")
    print("  Изменение LAN может прервать SSH. Без подтверждения будет автоматический откат через 5 минут.")
    return config


def firewall_preflight():
    for unit in ("firewalld.service", "ufw.service"):
        if service_state(unit)["active"]:
            raise GatewayError(f"Активен {unit}. Сначала согласуйте правила маршрутизации с этим firewall.")
    if service_state("nftables.service")["enabled"] in ("enabled", "enabled-runtime"):
        raise GatewayError("Включён nftables.service. Для отдельного шлюза нужен один владелец правил; см. руководство по миграции.")
    rules = json.loads(run(["nft", "-j", "list", "ruleset"]).stdout)["nftables"]
    foreign_chains = set()
    for entry in rules:
        chain = entry.get("chain", {})
        if chain.get("table") == TABLE and chain.get("family") == "inet":
            if not CONFIG_FILE.is_file():
                raise GatewayError(f"Обнаружена таблица {TABLE} без конфигурации этой утилиты. Нужна ручная проверка владельца правил.")
            continue
        if chain.get("hook") == "forward" or chain.get("type") == "nat":
            foreign_chains.add((chain["family"], chain["table"], chain["name"]))
            if chain.get("policy") == "drop":
                raise GatewayError("Есть чужая цепочка FORWARD с policy drop. Требуется ручное согласование firewall.")
    for entry in rules:
        rule = entry.get("rule", {})
        key = (rule.get("family"), rule.get("table"), rule.get("chain"))
        if key in foreign_chains:
            raise GatewayError(f"Уже настроены правила пересылки/NAT в {rule['table']}. Они не будут перезаписаны; см. руководство.")
    legacy = run(["iptables-legacy-save"], check=False) if shutil.which("iptables-legacy-save") else None
    if legacy and any(line.startswith("-A FORWARD ") or "-j MASQUERADE" in line or "-j SNAT" in line or "-j DNAT" in line or line.startswith(":FORWARD DROP") for line in legacy.stdout.splitlines()):
        raise GatewayError("Обнаружена маршрутизация через iptables-legacy. Требуется ручная миграция на один механизм NAT.")


def wan_candidates(config):
    result = []
    for device in devices():
        if device["name"] == config["lan_interface"]:
            continue
        if device["type"] == "ethernet" and device["usb"]:
            path = nm_value("GENERAL.PATH", "device", device["name"])
            if fnmatch.fnmatchcase(path, config["usb_path"]):
                result.append((device["name"], config["usb_uuid"]))
        elif device["name"] == config.get("gsm_device"):
            result.append((device["name"], config["gsm_uuid"]))
    return result


def ssh_unit():
    for unit in ("ssh.service", "sshd.service"):
        loaded = run(["systemctl", "show", "-p", "LoadState", "--value", unit], check=False).stdout.strip()
        if loaded == "loaded":
            return unit
    raise GatewayError("SSH-сервер не установлен. Установите openssh-server или отключите этот пункт мастера.")


def candidate_files():
    paths = set(OWNED_FILES)
    for directory in (Path("/etc/netplan"), Path("/etc/NetworkManager/system-connections")):
        if directory.is_dir():
            paths.update(path for path in directory.iterdir() if path.is_file() or path.is_symlink())
    return paths


def file_info(path):
    if not path.exists() and not path.is_symlink():
        return {"kind": "absent"}
    stat = path.lstat()
    info = {"mode": stat.st_mode & 0o7777, "uid": stat.st_uid, "gid": stat.st_gid}
    if path.is_symlink():
        info.update(kind="symlink", target=os.readlink(path))
    elif path.is_file():
        info.update(kind="file", sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    else:
        raise GatewayError(f"Ожидался файл, но обнаружен другой объект: {path}")
    return info


def backup_configuration(config):
    BACKUP_ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    backup = BACKUP_ROOT / (datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid4().hex[:8])
    backup.mkdir(mode=0o700)
    shutil.copy2(Path(__file__), backup / "usb_gateway.py")
    files = {}
    for path in sorted(candidate_files()):
        info = file_info(path)
        files[str(path)] = info
        if info["kind"] == "file":
            destination = backup / "files" / str(path).lstrip("/")
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            shutil.copy2(path, destination)
    involved = {config["lan_interface"]}
    previous = json.loads(CONFIG_FILE.read_text()) if CONFIG_FILE.is_file() else {}
    if previous:
        involved.add(previous["lan_interface"])
    involved.update(device for device, profile in wan_candidates(config))
    existing = set(run(["nmcli", "-g", "UUID", "connection", "show"]).stdout.splitlines())
    profiles = [config["lan_uuid"], config["usb_uuid"], config.get("gsm_uuid")]
    units = [SERVICE, "NetworkManager.service"]
    if config["enable_ssh"]:
        units.append(ssh_unit())
    manifest = {
        "status": "pending",
        "files": files,
        "changed": [],
        "created_profiles": [profile for profile in profiles if profile and profile not in existing],
        "active_profiles": [profile for profile, interface in active_connections() if interface in involved],
        "ip_forward": Path("/proc/sys/net/ipv4/ip_forward").read_text().strip(),
        "services": {unit: service_state(unit) for unit in units},
        "timer": "usb-gateway-rollback-" + backup.name,
    }
    write_json(backup / "manifest.json", manifest)
    return backup


def seal_backup(backup, manifest):
    before = manifest["files"]
    paths = candidate_files() | {Path(name) for name in before}
    manifest["changed"] = [str(path) for path in sorted(paths) if file_info(path) != before.get(str(path), {"kind": "absent"})]
    write_json(backup / "manifest.json", manifest)


def backup_path(value):
    path = Path(value).resolve()
    if path.parent != BACKUP_ROOT.resolve() or not (path / "manifest.json").is_file():
        raise GatewayError("Укажите каталог резервной копии из " + str(BACKUP_ROOT))
    return path


def confirm(backup):
    with (backup / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        manifest = json.loads((backup / "manifest.json").read_text())
        if manifest["status"] == "confirmed":
            print("Настройки уже подтверждены.")
            return
        if manifest["status"] != "pending":
            raise GatewayError("Эта настройка уже отменена.")
        seal_backup(backup, manifest)
        manifest["status"] = "confirmed"
        write_json(backup / "manifest.json", manifest)
        run(["systemctl", "stop", manifest["timer"] + ".timer"], check=False)
        config = load_config()
        config.pop("pending_backup", None)
        write_json(CONFIG_FILE, config)
    print("Настройки сохранены. Автоматический откат отменён.")


def rollback(backup, automatic=False):
    with (backup / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        manifest = json.loads((backup / "manifest.json").read_text())
        if manifest["status"] == "rolled-back" or (automatic and manifest["status"] == "confirmed"):
            return
        if CONFIG_FILE.is_file():
            current = load_config().get("backup")
            if current and Path(current) != backup:
                raise GatewayError("Откатывайте настройки в обратном порядке: указана не последняя резервная копия.")
        if manifest["status"] == "pending":
            seal_backup(backup, manifest)
        print(f"Восстановление конфигурации из {backup}", flush=True)
        run(["sysctl", "-w", "net.ipv4.ip_forward=0"])
        run(["systemctl", "stop", SERVICE], check=False)
        run(["systemctl", "disable", SERVICE], check=False)
        table = run(["nft", "list", "table", "inet", TABLE], check=False)
        if table.returncode == 0:
            run(["nft", "delete", "table", "inet", TABLE])
        existing = set(run(["nmcli", "-g", "UUID", "connection", "show"]).stdout.splitlines())
        for profile in manifest["created_profiles"]:
            if profile in existing:
                run(["nmcli", "connection", "delete", "uuid", profile])
        for name in manifest["changed"]:
            path = Path(name)
            info = manifest["files"].get(name, {"kind": "absent"})
            if path.exists() or path.is_symlink():
                path.unlink()
            if info["kind"] == "absent":
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            if info["kind"] == "symlink":
                path.symlink_to(info["target"])
            else:
                shutil.copy2(backup / "files" / name.lstrip("/"), path)
                path.chmod(info["mode"])
            os.chown(path, info["uid"], info["gid"], follow_symlinks=False)
        run(["systemctl", "daemon-reload"])
        if shutil.which("netplan"):
            run(["netplan", "generate"])
        run(["nmcli", "connection", "reload"])
        failures = []
        for profile in manifest["active_profiles"]:
            result = run(["nmcli", "--wait", "20", "connection", "up", "uuid", profile], check=False)
            if result.returncode:
                failures.append(result.stdout.strip())
        for unit, state in manifest["services"].items():
            if state["enabled"] != "not-found":
                operation = "enable" if state["enabled"] in ("enabled", "enabled-runtime") else "disable"
                args = ["systemctl", operation, unit]
                if state["enabled"] == "enabled-runtime":
                    run(["systemctl", "disable", unit], check=False)
                    args.append("--runtime")
                result = run(args, check=False)
                if result.returncode and state["enabled"] != "static":
                    failures.append(result.stdout.strip())
            if unit == SERVICE and state["active"]:
                run(["systemctl", "start", SERVICE])
        run(["sysctl", "-w", "net.ipv4.ip_forward=" + manifest["ip_forward"]])
        manifest["status"] = "rolled-back"
        write_json(backup / "manifest.json", manifest)
        run(["systemctl", "stop", manifest["timer"] + ".timer"], check=False)
        for unit, state in manifest["services"].items():
            if unit in ("ssh.service", "sshd.service") and not state["active"]:
                result = run(["systemctl", "stop", unit], check=False)
                if result.returncode:
                    failures.append(result.stdout.strip())
        if failures:
            raise GatewayError("Файлы восстановлены, но часть профилей/служб требует проверки:\n" + "\n".join(failures))
    print("Исходная конфигурация восстановлена.")


def firewall_rules(config):
    lan = json.dumps(config["lan_interface"])
    network = ipaddress.ip_interface(config["lan_address"]).network
    return f"""add table inet {TABLE}
flush table inet {TABLE}

table inet {TABLE} {{
    set wan_interfaces {{
        type ifname;
    }}

    chain forward {{
        type filter hook forward priority filter; policy accept;
        iifname {lan} oifname @wan_interfaces ip saddr {network} ct state {{ new, established, related }} counter accept
        iifname @wan_interfaces oifname {lan} ip daddr {network} ct state {{ established, related }} counter accept
        iifname {lan} counter drop
        oifname {lan} counter drop
    }}

    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr {network} oifname @wan_interfaces counter masquerade
    }}
}}
"""


def active_wans(config):
    profiles = {config["usb_uuid"], config.get("gsm_uuid")}
    result = []
    for profile, device in active_connections():
        if profile not in profiles or not device:
            continue
        interface = nm_value("GENERAL.IP-IFACE", "device", device)
        if interface and interface != config["lan_interface"] and ipv4_networks(interface):
            result.append(interface)
    return sorted(set(result))


def sync_wan(exclude=""):
    with SYNC_LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        config = load_config()
        network = ipaddress.ip_interface(config["lan_address"]).network
        interfaces = []
        for interface in active_wans(config):
            if interface == exclude:
                continue
            if any(address.network.overlaps(network) for address in ipv4_networks(interface)):
                print(f"Подсеть {interface} пересекается с LAN {network}; пересылка через него заблокирована.", file=sys.stderr)
                continue
            interfaces.append(interface)
        commands = f"flush set inet {TABLE} wan_interfaces\n"
        if interfaces:
            names = ", ".join(json.dumps(interface) for interface in interfaces)
            commands += f"add element inet {TABLE} wan_interfaces {{ {names} }}\n"
        run(["nft", "-f", "-"], input_text=commands)


def start_router():
    run(["nft", "-c", "-f", RULES_FILE])
    with SYNC_LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        run(["nft", "-f", RULES_FILE])
    run(["sysctl", "-w", "net.ipv4.ip_forward=1"])
    # При загрузке система ещё не должна ждать NetworkManager до network-pre.target.
    if service_state("NetworkManager.service")["active"]:
        sync_wan()


def install_files(config):
    CONFIG_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    atomic_write(INSTALLED_SCRIPT, Path(__file__).read_text(), 0o755)
    write_json(CONFIG_FILE, config)
    atomic_write(RULES_FILE, firewall_rules(config))
    atomic_write(SYSCTL_FILE, "net.ipv4.ip_forward=1\n", 0o644)
    atomic_write(SERVICE_FILE, f"""[Unit]
Description=USB Internet Gateway
DefaultDependencies=no
Wants=network-pre.target
Before=network-pre.target shutdown.target
After=local-fs.target systemd-sysctl.service
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/python3 {INSTALLED_SCRIPT} _start
ExecReload=/usr/bin/python3 {INSTALLED_SCRIPT} _start
ExecStop=/usr/sbin/nft delete table inet {TABLE}

[Install]
WantedBy=multi-user.target
""", 0o644)
    atomic_write(DISPATCHER, f"#!/bin/sh\nexec /usr/bin/python3 {INSTALLED_SCRIPT} _dispatch \"$1\" \"$2\"\n", 0o755)
    PRE_UP.parent.mkdir(parents=True, exist_ok=True)
    if PRE_UP.exists() or PRE_UP.is_symlink():
        PRE_UP.unlink()
    PRE_UP.symlink_to(Path("..") / DISPATCHER.name)


def set_profile(profile, name, kind, properties):
    existing = set(run(["nmcli", "-g", "UUID", "connection", "show"]).stdout.splitlines())
    if profile in existing:
        args = ["nmcli", "connection", "modify", "uuid", profile]
    else:
        args = ["nmcli", "connection", "add", "type", kind, "con-name", name, "connection.uuid", profile, "ifname", "*"]
    run(args + properties, timeout=60)


def configure_profiles(config, previous):
    lan = config["lan_interface"]
    if previous and previous["lan_interface"] != lan:
        old = previous.get("previous_lan_profile")
        if old:
            run(["nmcli", "connection", "modify", "uuid", old, "connection.autoconnect", previous["previous_lan_autoconnect"]])
        config["previous_lan_profile"] = None
        config["previous_lan_autoconnect"] = None
    original = nm_value("GENERAL.CON-UUID", "device", lan)
    if original and original != "--" and original != config["lan_uuid"]:
        config["previous_lan_profile"] = original
        config["previous_lan_autoconnect"] = nm_value("connection.autoconnect", "connection", original)
        run(["nmcli", "connection", "modify", "uuid", original, "connection.autoconnect", "no"])
    # Отдельный LAN-профиль не смешивает новые адреса со списками из исходного Netplan.
    set_profile(config["lan_uuid"], "usb-gateway-lan", "ethernet", [
        "connection.interface-name", lan, "connection.autoconnect", "no",
        "connection.autoconnect-priority", "999", "match.interface-name", "",
        "ipv4.method", "manual", "ipv4.addresses", config["lan_address"],
        "ipv4.gateway", "", "ipv4.dns", "", "ipv4.routes", "",
        "ipv4.never-default", "yes", "ipv6.method", "disabled",
    ])
    dns = [
        "ipv4.dns", ",".join(config["dns"]),
        "ipv4.ignore-auto-dns", "yes" if config["dns"] else "no",
        "ipv4.dns-priority", "-50", "ipv4.never-default", "no",
        "ipv4.route-metric", "100", "ipv4.may-fail", "no",
        "ipv6.method", "disabled", "connection.autoconnect", "no",
    ]
    set_profile(config["usb_uuid"], "usb-gateway-usb", "ethernet", [
        "connection.interface-name", "", "match.path", config["usb_path"],
        "match.interface-name", "!" + lan, "ipv4.method", "auto",
        "connection.autoconnect-priority", "999",
    ] + dns)
    if config.get("gsm_uuid"):
        set_profile(config["gsm_uuid"], "usb-gateway-cellular", "gsm", [
            "connection.interface-name", "", "gsm.device-id", config["gsm_device_id"],
            "gsm.apn", config["gsm_apn"], "gsm.auto-config", "no",
            "gsm.username", config["gsm_username"], "ipv4.method", "auto",
        ] + dns)
    old_gsm = previous.get("gsm_uuid")
    if old_gsm and old_gsm != config.get("gsm_uuid"):
        run(["nmcli", "connection", "delete", "uuid", old_gsm])
    write_json(CONFIG_FILE, config)


def apply_configuration(config, previous, backup, manifest, candidates):
    install_files(config)
    run(["systemctl", "daemon-reload"])
    run([
        "systemd-run", "--unit=" + manifest["timer"],
        f"--on-active={ROLLBACK_SECONDS}s", "--timer-property=AccuracySec=1s",
        "/usr/bin/python3", backup / "usb_gateway.py", "rollback", backup, "--automatic",
    ])
    configure_profiles(config, previous)
    run(["nft", "-c", "-f", RULES_FILE])
    if RESOLV_FILE.exists() or RESOLV_FILE.is_symlink():
        RESOLV_FILE.unlink()
    RESOLV_FILE.symlink_to("/run/NetworkManager/no-stub-resolv.conf")
    run(["systemctl", "enable", "NetworkManager.service", SERVICE])
    if config["enable_ssh"]:
        run(["systemctl", "enable", "--now", ssh_unit()])
    run(["systemctl", "restart", SERVICE])
    for profile in (config["lan_uuid"], config["usb_uuid"], config.get("gsm_uuid")):
        if profile:
            run(["nmcli", "connection", "modify", "uuid", profile, "connection.autoconnect", "yes"])
    for device, profile in candidates:
        result = run([
            "nmcli", "--ask", "--wait", "60", "connection", "up",
            "uuid", profile, "ifname", device,
        ], check=False, capture=False, timeout=90)
        if result.returncode:
            print("USB-канал пока не поднят. Настройки сохраняются; причину покажет check.", flush=True)
    sync_wan()
    seal_backup(backup, manifest)
    print(f"Применяется LAN {config['lan_address']}. При разрыве SSH подключитесь по новому адресу.", flush=True)
    print(f"Подтверждение: sudo {INSTALLED_SCRIPT} confirm", flush=True)
    run(["nmcli", "--wait", "30", "connection", "up", "uuid", config["lan_uuid"], "ifname", config["lan_interface"]], timeout=40)


def configure(config):
    firewall_preflight()
    candidates = wan_candidates(config)
    if len(candidates) > 1:
        raise GatewayError("Для настройки оставьте один USB-источник интернета либо выберите один USB-порт.")
    if config["enable_ssh"]:
        ssh_unit()
    if ask("Для применения введите ПРИМЕНИТЬ") != "ПРИМЕНИТЬ":
        raise GatewayError("Настройка отменена; изменения не применялись.")
    previous = json.loads(CONFIG_FILE.read_text()) if CONFIG_FILE.is_file() else {}
    if previous.get("pending_backup"):
        raise GatewayError("Другая настройка ожидает confirm или rollback.")
    backup = backup_configuration(config)
    manifest = json.loads((backup / "manifest.json").read_text())
    config["pending_backup"] = str(backup)
    config["backup"] = str(backup)
    print(f"Резервная копия: {backup}", flush=True)
    try:
        with (backup / "lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            apply_configuration(config, previous, backup, manifest, candidates)
        print("Проверьте доступ с клиента. Без подтверждения конфигурация будет отменена таймером.", flush=True)
        if ask("Для сохранения введите СОХРАНИТЬ") == "СОХРАНИТЬ":
            confirm(backup)
        else:
            rollback(backup)
    except BaseException as error:
        current = json.loads((backup / "manifest.json").read_text())
        if current["status"] == "pending":
            print(f"Настройка прервана: {error}. Выполняется откат.", file=sys.stderr, flush=True)
            rollback(backup)
        raise


def show_status(config):
    print(f"LAN: {config['lan_interface']}, {config['lan_address']}")
    print(f"USB DHCP: {config['usb_path']}")
    print(f"DNS: {', '.join(config['dns']) if config['dns'] else 'автоматически'}")
    if config.get("pending_backup"):
        print("Ожидается confirm; автоматический откат ещё не отменён.")
    for args in (
        ["ip", "-br", "a"], ["ip", "-4", "route"],
        ["nmcli", "device", "status"],
        ["systemctl", "--no-pager", "--full", "status", SERVICE],
        ["sysctl", "net.ipv4.ip_forward"],
        ["nft", "list", "table", "inet", TABLE],
    ):
        result = run(args, check=False)
        print("\n" + result.stdout.strip())


def check_gateway(config):
    show_status(config)
    failed = False
    expected = ipaddress.ip_interface(config["lan_address"])
    if expected not in ipv4_networks(config["lan_interface"]):
        print("Ошибка: настроенный IPv4-адрес LAN не назначен.")
        failed = True
    if Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() != "1":
        print("Ошибка: IPv4 forwarding выключен.")
        failed = True
    if not service_state(SERVICE)["active"]:
        print("Ошибка: служба шлюза не работает.")
        failed = True
    interfaces = active_wans(config)
    if not interfaces:
        print("Ошибка: нет активного USB-профиля с IPv4. Проверьте режим модема, DHCP или SIM/APN.")
        return 1
    result = run(["nft", "-j", "list", "set", "inet", TABLE, "wan_interfaces"], check=False)
    allowed = set()
    if result.returncode == 0:
        for entry in json.loads(result.stdout)["nftables"]:
            allowed.update(entry.get("set", {}).get("elem", []))
    for interface in interfaces:
        if interface not in allowed:
            print(f"Ошибка: {interface} не добавлен в NAT. Проверьте журнал службы и NetworkManager-dispatcher.")
            failed = True
    route = run(["ip", "-j", "-4", "route", "get", "1.1.1.1"], check=False)
    if route.returncode or not any(item.get("dev") in interfaces for item in json.loads(route.stdout)):
        print("Ошибка: основной маршрут к внешнему IP не проходит через выбранный USB-профиль.")
        failed = True
    for interface in interfaces:
        print(f"\nПроверка внешнего IP через {interface}:", flush=True)
        result = run(["ping", "-I", interface, "-c", "3", "-W", "3", "1.1.1.1"], check=False)
        print(result.stdout)
        failed |= result.returncode != 0
    print("Проверка DNS example.com:", flush=True)
    result = run(["getent", "ahostsv4", "example.com"], check=False, timeout=20)
    print(result.stdout)
    failed |= result.returncode != 0
    print("Проверки платы завершены с ошибками." if failed else "Проверки платы пройдены. Доступ клиента через NAT проверяется отдельно.")
    return int(failed)


def main():
    parser = argparse.ArgumentParser(description="Интерактивная настройка IPv4-шлюза USB → Ethernet на Linux.")
    parser.add_argument("command", nargs="?", default="configure", choices=("configure", "plan", "status", "check", "confirm", "rollback"))
    parser.add_argument("backup", nargs="?", help="Каталог резервной копии для rollback")
    parser.add_argument("--automatic", action="store_true", help=argparse.SUPPRESS)
    if len(sys.argv) > 1 and sys.argv[1] in ("_start", "_dispatch"):
        if os.geteuid() != 0:
            raise GatewayError("Служба шлюза должна работать от root.")
        if sys.argv[1] == "_start":
            start_router()
        elif CONFIG_FILE.is_file() and service_state(SERVICE)["active"]:
            interface, action = sys.argv[2:4]
            config = load_config()
            profiles = {profile for profile in (config["usb_uuid"], config.get("gsm_uuid")) if profile}
            if (
                os.environ.get("CONNECTION_UUID") in profiles
                and action in ("pre-up", "up", "down", "dhcp4-change", "reapply")
            ):
                sync_wan(interface if action == "down" else "")
        return 0
    args = parser.parse_args()
    if args.command != "plan" and os.geteuid() != 0:
        raise GatewayError("Запустите эту команду через sudo.")
    if args.command == "rollback":
        if not args.backup:
            raise GatewayError("Укажите каталог резервной копии: rollback /var/lib/usb-internet-gateway/backups/…")
        rollback(backup_path(args.backup), args.automatic)
        return 0
    if args.command == "confirm":
        config = load_config()
        if not config.get("pending_backup"):
            print("Нет настройки, ожидающей подтверждения.")
            return 0
        confirm(backup_path(config["pending_backup"]))
        return 0
    if args.command in ("configure", "plan"):
        require_tools()
        config = wizard()
        if args.command == "configure":
            with Path("/run/usb-internet-gateway-configure.lock").open("a") as lock:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise GatewayError("Другой экземпляр configure уже выполняется.") from None
                configure(config)
        else:
            print("\nЭто предварительный план. Системные настройки не изменены.")
        return 0
    config = load_config()
    if args.command == "status":
        show_status(config)
        return 0
    return check_gateway(config)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (GatewayError, OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        sys.exit(1)
    except (KeyboardInterrupt, EOFError):
        print("\nОперация отменена.", file=sys.stderr)
        sys.exit(130)
