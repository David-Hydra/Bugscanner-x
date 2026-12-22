import os
import sys
import subprocess

class C:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    RED     = "\033[91m"
    CYAN    = "\033[96m"
    MAGENTA = "\033[95m"
    WHITE   = "\033[97m"
    GREY    = "\033[90m"
    BLUE    = "\033[94m"

OPTION1_SCRIPT = r'''#!/usr/bin/env python3

import os
import queue
import socket
import ssl
import sys
import threading
import warnings
from datetime import datetime

warnings.filterwarnings("ignore", category=DeprecationWarning)
os.environ["PYTHONWARNINGS"] = "ignore::DeprecationWarning"


class Palette:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    CYAN = "\033[96m"
    MAGENTA = "\033[95m"
    WHITE = "\033[97m"
    GREY = "\033[90m"
    BLUE = "\033[94m"


def paint_for_status(code):
    if code is None:
        return Palette.RED
    if 100 <= code < 200:
        return Palette.BLUE
    if 200 <= code < 300:
        return Palette.GREEN
    if 300 <= code < 400:
        return Palette.YELLOW
    if code in (401, 403):
        return Palette.MAGENTA
    if 400 <= code < 600:
        return Palette.RED
    return Palette.RESET


DEFAULT_METHOD = "GET"
DEFAULT_PORT = 443
DEFAULT_TLS_KEY = "4"
DEFAULT_THREADS = 10
DEFAULT_TIMEOUT = 10

SUPPORTED_METHODS = ["GET", "HEAD", "DELETE", "TRACE", "OPTIONS", "POST", "PUT"]

CLEARTEXT_PORTS = {80, 8080, 8000, 8888, 3000, 3128}


def resolve_tls_choice(key):
    if key == "5":
        return "AUTO", None
    if key == "3":
        return "TLSv1.2", getattr(ssl.TLSVersion, "TLSv1_2", None)
    if key == "4":
        return "TLSv1.3", getattr(ssl.TLSVersion, "TLSv1_3", None)
    if key == "2":
        return "TLSv1.1", getattr(ssl.TLSVersion, "TLSv1_1", None)
    if key == "1":
        return "TLSv1.0", getattr(ssl.TLSVersion, "TLSv1", None)
    return "AUTO", None


collected = []
collected_lock = threading.Lock()
pause_gate = threading.Event()
pause_gate.set()
halt = threading.Event()
counter_lock = threading.Lock()
completed = 0
grand_total = 0
console_lock = threading.Lock()


def send_probe(sock, host, method):
    request = (
        f"{method} / HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"Connection: close\r\n"
        f"User-Agent: SNI-Tester/4.2\r\n\r\n"
    )
    sock.sendall(request.encode())
    buffer = b""
    while b"\r\n\r\n" not in buffer:
        try:
            piece = sock.recv(4096)
        except Exception:
            break
        if not piece:
            break
        buffer += piece
    return buffer


def dissect_response(raw):
    status = None
    server = "N/A"
    location = ""
    try:
        head = raw.split(b"\r\n\r\n")[0].decode(errors="replace")
        lines = head.split("\r\n")
        if lines:
            pieces = lines[0].split(" ", 2)
            if len(pieces) >= 2 and pieces[1].isdigit():
                status = int(pieces[1])
        for line in lines[1:]:
            low = line.lower()
            if low.startswith("server:"):
                server = line.split(":", 1)[1].strip()
            elif low.startswith("location:"):
                location = line.split(":", 1)[1].strip()
    except Exception:
        pass
    return status, server, location


def lookup_ip(host):
    try:
        return socket.gethostbyname(host)
    except Exception:
        return None


def build_context(version, verify_peer):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if verify_peer:
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
    else:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    if version is not None:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            try:
                ctx.minimum_version = version
                ctx.maximum_version = version
            except Exception:
                pass
    return ctx


def try_tls(host, port, method, timeout, version):
    for verify_peer in (True, False):
        try:
            ctx = build_context(version, verify_peer)
            with socket.create_connection((host, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
                    negotiated = tls_sock.version() or "SSL"
                    raw = send_probe(tls_sock, host, method)
                    status, server, location = dissect_response(raw)
                    if status is not None:
                        return status, server, location, negotiated, None
        except ssl.SSLCertVerificationError:
            if not verify_peer:
                return None, None, None, None, "SSL CertErr"
            continue
        except ssl.SSLError as exc:
            text = str(exc)
            lowered = text.lower()
            if "UNSUPPORTED_PROTOCOL" in text or "VERSION" in text or "wrong version" in lowered:
                return None, None, None, None, "TLS version rejected"
            if "record layer" in lowered or "WRONG_VERSION" in text:
                return None, None, None, None, "SSL handshake fail"
            return None, None, None, None, f"SSL:{text[:20]}"
        except socket.timeout:
            return None, None, None, None, "Timeout"
        except ConnectionRefusedError:
            return None, None, None, None, "Refused"
        except OSError as exc:
            return None, None, None, None, f"OS:{exc.strerror}"
        except Exception as exc:
            return None, None, None, None, str(exc)[:25]

    return None, None, None, None, "SSL failed"


def try_cleartext(host, port, method, timeout):
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            raw = send_probe(sock, host, method)
            status, server, location = dissect_response(raw)
            if status is not None:
                return status, server, location, None
            return None, None, None, "No HTTP response"
    except socket.timeout:
        return None, None, None, "Timeout"
    except ConnectionRefusedError:
        return None, None, None, "Refused"
    except OSError as exc:
        return None, None, None, f"OS:{exc.strerror}"
    except Exception as exc:
        return None, None, None, str(exc)[:25]


def probe_host(host, port, method, timeout, tls_label, tls_version):
    ip = lookup_ip(host)
    entry = {
        "host": host,
        "ip": ip or "N/A",
        "port": port,
        "method": method,
        "status": None,
        "server": "N/A",
        "redirect": "",
        "tls": tls_label,
        "error": None,
        "responded": False,
        "time": datetime.now().strftime("%H:%M:%S"),
    }

    if ip is None:
        entry["error"] = "DNS fail"
        return entry

    if port in CLEARTEXT_PORTS:
        status, server, location, err = try_cleartext(host, port, method, timeout)
        entry["tls"] = "HTTP"
        if status is not None:
            entry.update(responded=True, status=status, server=server, redirect=location)
        else:
            entry["error"] = err

    elif port == 443:
        status, server, location, negotiated, err = try_tls(host, port, method, timeout, tls_version)
        if status is not None:
            entry["tls"] = negotiated
            entry.update(responded=True, status=status, server=server, redirect=location)
        else:
            entry["error"] = err

    else:
        status, server, location, negotiated, err_tls = try_tls(
            host, port, method, timeout, tls_version
        )
        if status is not None:
            entry["tls"] = negotiated
            entry.update(responded=True, status=status, server=server, redirect=location)
        else:
            status, server, location, err_plain = try_cleartext(host, port, method, timeout)
            entry["tls"] = "HTTP"
            if status is not None:
                entry.update(responded=True, status=status, server=server, redirect=location)
            else:
                entry["error"] = err_tls or err_plain

    return entry


def render_row(entry):
    status_text = (
        str(entry["status"]) if entry["status"] is not None
        else (entry["error"] or "ERR")
    )
    colour = paint_for_status(entry["status"])

    server = entry.get("server") or "N/A"
    if len(server) > 20:
        server = server[:19] + "."

    return (
        f"{colour}{Palette.BOLD}{entry['method']:<6}{Palette.RESET}"
        f"  "
        f"{colour}{Palette.BOLD}{status_text:<5}{Palette.RESET}"
        f"  "
        f"{Palette.CYAN}{entry.get('ip') or 'N/A':<18}{Palette.RESET}"
        f"  "
        f"{Palette.WHITE}{server:<22}{Palette.RESET}"
        f"  "
        f"{Palette.GREY}{str(entry['port']):<5}{Palette.RESET}"
        f"  "
        f"{colour}{entry['host']}{Palette.RESET}"
    )


def worker(task_queue, port, method, timeout, tls_label, tls_version):
    global completed
    while not halt.is_set():
        pause_gate.wait()
        try:
            host = task_queue.get_nowait()
        except queue.Empty:
            break

        entry = probe_host(host, port, method, timeout, tls_label, tls_version)

        with collected_lock:
            collected.append(entry)
        with counter_lock:
            completed += 1
            done = completed

        with console_lock:
            sys.stdout.write("\r\033[K")
            if entry["responded"]:
                print(render_row(entry))
            sys.stdout.write(
                f"{Palette.GREY}  Progress: {done}/{grand_total}{Palette.RESET}"
            )
            sys.stdout.flush()

        task_queue.task_done()


def write_report(path):
    responders = [r for r in collected if r["responded"]]
    silent = [r for r in collected if not r["responded"]]

    with open(path, "w") as fh:
        fh.write(f"SNI Test Results - {datetime.now()}\n")
        fh.write("=" * 150 + "\n")
        fh.write(
            f"{'METHOD':<8}  {'STATUS':<6}  {'IP':<18}  "
            f"{'SERVER':<24}  {'PORT':<6}  {'TLS':<10}  {'HOST':<40}  REDIRECT\n"
        )
        fh.write("-" * 150 + "\n")
        fh.write("-- RESPONDED --\n")
        for r in responders:
            status_text = (
                str(r["status"]) if r["status"] is not None
                else (r["error"] or "ERR")
            )
            fh.write(
                f"{r['method']:<8}  {status_text:<6}  {r['ip']:<18}  "
                f"{r['server']:<24}  {r['port']:<6}  {r.get('tls', ''):<10}  "
                f"{r['host']:<40}  {r['redirect']}\n"
            )
        fh.write("\n-- NO RESPONSE --\n")
        for r in silent:
            fh.write(
                f"{r['method']:<8}  {'ERR':<6}  {r['ip']:<18}  "
                f"{'N/A':<24}  {r['port']:<6}  {'N/A':<10}  "
                f"{r['host']:<40}  {r.get('error', '')}\n"
            )
        fh.write("\n" + "=" * 50 + "\n")
        fh.write(f"Total tested : {len(collected)}\n")
        fh.write(f"Responded    : {len(responders)}\n")
        fh.write(f"No response  : {len(silent)}\n")

    print(f"\n{Palette.CYAN}[SAVED] {path}{Palette.RESET}")


def print_summary():
    responders = [r for r in collected if r["responded"]]
    ok = [r for r in responders if isinstance(r["status"], int) and 200 <= r["status"] < 300]
    redirects = [r for r in responders if isinstance(r["status"], int) and 300 <= r["status"] < 400]
    forbidden = [r for r in responders if isinstance(r["status"], int) and r["status"] in (401, 403)]
    errors = [
        r for r in responders
        if isinstance(r["status"], int) and r["status"] >= 400 and r["status"] not in (401, 403)
    ]
    silent = [r for r in collected if not r["responded"]]

    print(f"\n\n{Palette.BOLD}{Palette.WHITE}{'=' * 50}{Palette.RESET}")
    print(f"{Palette.BOLD}{Palette.CYAN}  RESULTS SUMMARY{Palette.RESET}")
    print(f"{Palette.WHITE}{'=' * 50}{Palette.RESET}")
    print(f"  {Palette.GREEN}2xx Success    : {len(ok)}{Palette.RESET}")
    print(f"  {Palette.YELLOW}3xx Redirect   : {len(redirects)}{Palette.RESET}")
    print(f"  {Palette.MAGENTA}401/403        : {len(forbidden)}{Palette.RESET}")
    print(f"  {Palette.RED}4xx/5xx Errors : {len(errors)}{Palette.RESET}")
    print(f"  {Palette.GREY}No Response    : {len(silent)}{Palette.RESET}")
    print(f"  Responded      : {len(responders)}/{grand_total}")
    print(f"{Palette.WHITE}{'=' * 50}{Palette.RESET}")


def command_loop():
    while not halt.is_set():
        try:
            line = input()
        except EOFError:
            break
        cmd = line.strip().lower()
        if cmd == "p":
            if pause_gate.is_set():
                pause_gate.clear()
                print(f"\n{Palette.YELLOW}[PAUSED]  type p + Enter to resume{Palette.RESET}")
            else:
                pause_gate.set()
                print(f"\n{Palette.GREEN}[RESUMED]{Palette.RESET}")
        elif cmd == "s":
            stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            with collected_lock:
                write_report(f"sni_{stamp}.txt")


def show_banner():
    print(Palette.CYAN + Palette.BOLD)
    print("╔═════════════════════════════════════════════════════╗")
    print("║          SNI Zero-Rating Tester  v4.2              ║")
    print("║  Threads | Port | TLS | Pause | Save | Clean Out   ║")
    print("╚═════════════════════════════════════════════════════╝")
    print(Palette.RESET)
    print(f"  {Palette.GREEN}GREEN   = 2xx  Success / Open{Palette.RESET}")
    print(f"  {Palette.YELLOW}YELLOW  = 3xx  Redirect (mid){Palette.RESET}")
    print(f"  {Palette.MAGENTA}MAGENTA = 401/403  Auth / Forbidden{Palette.RESET}")
    print(f"  {Palette.RED}RED     = 4xx/5xx  Error / Blocked{Palette.RESET}")
    print(f"  {Palette.BLUE}BLUE    = 1xx  Informational{Palette.RESET}")
    print()


def ask(prompt, fallback):
    answer = input(prompt).strip()
    return answer if answer else fallback


def load_hosts():
    raw = input(
        f"{Palette.WHITE}Hosts (comma-separated) or path to .txt file:{Palette.RESET}\n> "
    ).strip()

    if raw.endswith(".txt"):
        try:
            with open(raw) as fh:
                return [ln.strip() for ln in fh if ln.strip()]
        except FileNotFoundError:
            print(f"{Palette.RED}File not found: {raw}{Palette.RESET}")
            sys.exit(1)

    return [h.strip() for h in raw.split(",") if h.strip()]


def main():
    global grand_total

    show_banner()

    hosts = load_hosts()
    if not hosts:
        print(f"{Palette.RED}No hosts provided.{Palette.RESET}")
        sys.exit(1)

    print(f"\n{Palette.WHITE}Methods: {Palette.CYAN}{', '.join(SUPPORTED_METHODS)}{Palette.RESET}")
    method = ask(
        f"Method (default {DEFAULT_METHOD}): ", DEFAULT_METHOD
    ).upper()
    if method not in SUPPORTED_METHODS:
        print(f"{Palette.YELLOW}Unknown method, defaulting to {DEFAULT_METHOD}{Palette.RESET}")
        method = DEFAULT_METHOD

    port_input = ask(f"Port (default {DEFAULT_PORT}): ", str(DEFAULT_PORT))
    port = int(port_input) if port_input.isdigit() else DEFAULT_PORT

    if port in CLEARTEXT_PORTS:
        print(f"{Palette.GREY}  Port {port} -> plain HTTP{Palette.RESET}")
    elif port == 443:
        print(f"{Palette.GREY}  Port 443 -> SSL/TLS (cert error fallback enabled){Palette.RESET}")
    else:
        print(f"{Palette.GREY}  Port {port} -> try SSL first, fallback plain HTTP{Palette.RESET}")

    print(f"\n{Palette.WHITE}TLS Version (for SSL ports):{Palette.RESET}")
    print(f"  {Palette.CYAN}1{Palette.RESET} = TLSv1.0  (oldest, may be blocked by OpenSSL)")
    print(f"  {Palette.CYAN}2{Palette.RESET} = TLSv1.1")
    print(f"  {Palette.CYAN}3{Palette.RESET} = TLSv1.2")
    print(f"  {Palette.CYAN}4{Palette.RESET} = TLSv1.3  (recommended default)")
    print(f"  {Palette.CYAN}5{Palette.RESET} = AUTO     (let server decide)")

    tls_key = ask(
        f"Choose TLS [1-5] (default {DEFAULT_TLS_KEY} TLSv1.3): ", DEFAULT_TLS_KEY
    )
    tls_label, tls_version = resolve_tls_choice(tls_key)
    if tls_label == "AUTO" and tls_key != "5":
        print(
            f"{Palette.YELLOW}  TLS option {tls_key} not supported by this OpenSSL build, using AUTO{Palette.RESET}"
        )

    threads_input = ask(f"Threads (default {DEFAULT_THREADS}): ", str(DEFAULT_THREADS))
    num_threads = int(threads_input) if threads_input.isdigit() else DEFAULT_THREADS

    timeout_input = ask(f"Timeout seconds (default {DEFAULT_TIMEOUT}): ", str(DEFAULT_TIMEOUT))
    timeout = int(timeout_input) if timeout_input.isdigit() else DEFAULT_TIMEOUT

    auto_save = ask("Auto-save when done? (y/n, default y): ", "y").lower() != "n"

    grand_total = len(hosts)

    print(
        f"\n{Palette.CYAN}Testing {grand_total} host(s) | Port: {port} | "
        f"Method: {method} | TLS: {tls_label} | "
        f"Threads: {num_threads} | Timeout: {timeout}s{Palette.RESET}"
    )
    print(f"{Palette.GREY}  p + Enter = pause/resume     s + Enter = save now{Palette.RESET}")
    print(f"{Palette.GREY}  Only responding hosts shown{Palette.RESET}\n")

    print(
        f"{Palette.BOLD}{Palette.WHITE}"
        f"{'METHOD':<8}  {'STATUS':<5}  {'IP':<18}  {'SERVER':<22}  {'PORT':<5}  HOST"
        f"{Palette.RESET}"
    )
    print(f"{Palette.GREY}{'-' * 100}{Palette.RESET}")

    task_queue = queue.Queue()
    for host in hosts:
        task_queue.put(host)

    threading.Thread(target=command_loop, daemon=True).start()

    pool = []
    for _ in range(min(num_threads, grand_total)):
        thread = threading.Thread(
            target=worker,
            args=(task_queue, port, method, timeout, tls_label, tls_version),
        )
        thread.start()
        pool.append(thread)

    for thread in pool:
        thread.join()

    halt.set()
    print_summary()

    if auto_save:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        write_report(f"sni_{stamp}.txt")
    else:
        manual = ask(f"\n{Palette.WHITE}Filename to save (Enter to skip): {Palette.RESET}", "")
        if manual:
            write_report(manual if manual.endswith(".txt") else manual + ".txt")


if __name__ == "__main__":
    main()
'''

OPTION2_SCRIPT = r'''import socket
import ssl
import concurrent.futures
import os
import sys
import time
import datetime

GREEN = '\033[92m'
RED = '\033[91m'
YELLOW = '\033[93m'
RESET = '\033[0m'

HOSTS_FILE = 'hosts.txt'
TIMEOUT = 30
PORT = 443
CONNECT_TIMEOUT = 10
PAYLOAD = 'GET / HTTP/1.1\r\nHost: ssh.ethiodragon.sbs\r\nConnection: Upgrade\r\nUser-Agent: [ua]\r\nUpgrade: websocket\r\n\r\n'
SERVER_HOSTNAME = 'ssh.ethiodragon.sbs'
SUCCESS_RESPONSE = 'HTTP/1.1 101 Switching Protocols'

def check_host(host: str) -> tuple:
    ssl_sock = None
    sock = None
    success = False
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(CONNECT_TIMEOUT)
        sock.connect((host, PORT))
        ssl_sock = context.wrap_socket(sock, server_hostname=SERVER_HOSTNAME)
        ssl_sock.sendall(PAYLOAD.encode('utf-8'))
        response = ssl_sock.recv(4096)
        response_text = response.decode('utf-8', errors='ignore')
        if response_text.startswith(SUCCESS_RESPONSE):
            print(f'{GREEN}[SUCCESS]{RESET} Host {host}:{PORT} returned 101')
            success = True
        else:
            error_message = response_text.strip().splitlines()[0] if response_text else 'No response/Unexpected'
            print(f'{GREEN}[ALIVE]{RESET} Host {host}:{PORT} returned: {error_message}')
    except socket.timeout:
        print(f'{YELLOW}[UNREADCHED]{RESET} Host {host}:{PORT} - Connection or response timed out.')
    except (socket.error, ssl.SSLError) as e:
        print(f'{RED}[ERROR]{RESET} Host {host}:{PORT} - Network/SSL error: {e}')
    except Exception as e:
        print(f'{RED}[ERROR]{RESET} Host {host}:{PORT} - An unexpected error occurred: {e}')
    finally:
        if ssl_sock:
            ssl_sock.close()
        elif sock:
            sock.close()
    return (host, success)

if __name__ == '__main__':
    expiration_date = datetime.date(2029, 8, 1)
    today = datetime.date.today()
    if today > expiration_date:
        sys.exit(0)
    hosts_file_name = input(f'Enter the hosts file name (default: {HOSTS_FILE}): ').strip()
    if not hosts_file_name:
        hosts_file_name = HOSTS_FILE
    if not os.path.exists(hosts_file_name):
        print(f"{RED}Error: Host file '{hosts_file_name}' not found. Please create it.{RESET}")
        sys.exit(1)
    hosts_list = []
    try:
        with open(hosts_file_name, 'r') as file:
            for line in file:
                host = line.strip()
                if host and not host.startswith('#'):
                    hosts_list.append(host)
        if not hosts_list:
            print(f"{RED}No hosts found in '{hosts_file_name}'. Please add hosts (one per line).{RESET}")
            sys.exit(0)
    except Exception as e:
        print(f"{RED}Error reading hosts file '{hosts_file_name}': {e}{RESET}")
        sys.exit(1)
    print(f'\nStarting checks on {len(hosts_list)} hosts using a thread pool of {TIMEOUT}...\n')
    start_time = time.time()
    successful_hosts = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=TIMEOUT) as executor:
        future_to_host = {executor.submit(check_host, host): host for host in hosts_list}
        for future in concurrent.futures.as_completed(future_to_host):
            try:
                host, was_successful = future.result()
                if was_successful:
                    successful_hosts.append(host)
            except Exception as exc:
                host = future_to_host[future]
                print(f'{RED}[ERROR]{RESET} Host {host} generated an exception: {exc}')
    end_time = time.time()
    elapsed_time = end_time - start_time
    print(f'\n--- Script Finished in {elapsed_time:.2f} seconds ---')
    if successful_hosts:
        print(f"\n{GREEN}Hosts that returned 'HTTP/1.1 101 Switching Protocols':{RESET}")
        for host in successful_hosts:
            print(f'- {host}')
    else:
        print(f"{RED}No hosts returned 'HTTP/1.1 101 Switching Protocols'.{RESET}")
    print('\n------------------------------------\n')
'''

OPTION3_SCRIPT = r'''import socket
import ssl
import concurrent.futures
import os
import sys
import time
import datetime

GREEN = '\033[92m'
RED = '\033[91m'
YELLOW = '\033[93m'
RESET = '\033[0m'

HOSTS_FILE = 'hosts.txt'
TIMEOUT = 30
PORT = 443
CONNECT_TIMEOUT = 10
PAYLOAD = 'GET /hydraXD HTTP/1.1\r\nHost: hydra.vkwyk.co.za\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n'
SERVER_HOSTNAME = 'hydra.vkwyk.co.za'
SUCCESS_RESPONSE = 'HTTP/1.1 101 Switching Protocols'

def check_host(host: str) -> tuple:
    ssl_sock = None
    sock = None
    success = False
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(CONNECT_TIMEOUT)
        sock.connect((host, PORT))
        ssl_sock = context.wrap_socket(sock, server_hostname=SERVER_HOSTNAME)
        ssl_sock.sendall(PAYLOAD.encode('utf-8'))
        response = ssl_sock.recv(4096)
        response_text = response.decode('utf-8', errors='ignore')
        if response_text.startswith(SUCCESS_RESPONSE):
            print(f'{GREEN}[SUCCESS]{RESET} Host {host}:{PORT} returned 101')
            success = True
        else:
            error_message = response_text.strip().splitlines()[0] if response_text else 'No response/Unexpected'
            print(f'{GREEN}[ALIVE]{RESET} Host {host}:{PORT} returned: {error_message}')
    except socket.timeout:
        print(f'{YELLOW}[UNREADCHED]{RESET} Host {host}:{PORT} - Connection or response timed out.')
    except (socket.error, ssl.SSLError) as e:
        print(f'{RED}[ERROR]{RESET} Host {host}:{PORT} - Network/SSL error: {e}')
    except Exception as e:
        print(f'{RED}[ERROR]{RESET} Host {host}:{PORT} - An unexpected error occurred: {e}')
    finally:
        if ssl_sock:
            ssl_sock.close()
        elif sock:
            sock.close()
    return (host, success)

if __name__ == '__main__':
    expiration_date = datetime.date(2029, 8, 1)
    today = datetime.date.today()
    if today > expiration_date:
        sys.exit(0)
    hosts_file_name = input(f'Enter the hosts file name (default: {HOSTS_FILE}): ').strip()
    if not hosts_file_name:
        hosts_file_name = HOSTS_FILE
    if not os.path.exists(hosts_file_name):
        print(f"{RED}Error: Host file '{hosts_file_name}' not found. Please create it.{RESET}")
        sys.exit(1)
    hosts_list = []
    try:
        with open(hosts_file_name, 'r') as file:
            for line in file:
                host = line.strip()
                if host and not host.startswith('#'):
                    hosts_list.append(host)
        if not hosts_list:
            print(f"{RED}No hosts found in '{hosts_file_name}'. Please add hosts (one per line).{RESET}")
            sys.exit(0)
    except Exception as e:
        print(f"{RED}Error reading hosts file '{hosts_file_name}': {e}{RESET}")
        sys.exit(1)
    print(f'\nStarting checks on {len(hosts_list)} hosts using a thread pool of {TIMEOUT}...\n')
    start_time = time.time()
    successful_hosts = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=TIMEOUT) as executor:
        future_to_host = {executor.submit(check_host, host): host for host in hosts_list}
        for future in concurrent.futures.as_completed(future_to_host):
            try:
                host, was_successful = future.result()
                if was_successful:
                    successful_hosts.append(host)
            except Exception as exc:
                host = future_to_host[future]
                print(f'{RED}[ERROR]{RESET} Host {host} generated an exception: {exc}')
    end_time = time.time()
    elapsed_time = end_time - start_time
    print(f'\n--- Script Finished in {elapsed_time:.2f} seconds ---')
    if successful_hosts:
        print(f"\n{GREEN}Hosts that returned 'HTTP/1.1 101 Switching Protocols':{RESET}")
        for host in successful_hosts:
            print(f'- {host}')
    else:
        print(f"{RED}No hosts returned 'HTTP/1.1 101 Switching Protocols'.{RESET}")
    print('\n------------------------------------\n')
'''

def print_banner():
    
    print("")
    print("                  ██╗  ██╗")
    print("                  ╚██╗██╔╝")
    print("                   ╚███╔╝")
    print("                   ██╔██╗")
    print("                  ██╔╝ ██╗")
    print("                  ╚═╝  ╚═╝")
    print("")
    print(f"                {C.GREEN}   B {C.RED} U {C.WHITE} G  {C.BLUE}S {C.GREEN} C {C.GREY} A {C.BLUE} N  {C.RED}N {C.BLUE} E  {C.GREEN}R {C.WHITE} X")
    print("                   By THE GHOST GRAVE SQUAD (⌐■_■)")
    print(C.RESET)

def print_welcome():
    print(f"{C.RED} ☛ {C.GREEN}Welcome to {C.BOLD}{C.RED}BugScannerX")
    print(f"{C.RED} ☛ {C.GREEN}Built for hunters {C.GREY} 𓃬.{C.RESET}")
    print(f"{C.GREY}  Author  : {C.WHITE}Hydra{C.RESET}")
    print(f"{C.GREY}  Version : {C.WHITE}1.0{C.RESET}\n")

def print_menu():
    print(f"{C.BOLD}{C.WHITE}𓂃MAIN MENU{C.RESET}")
    print(f"{C.CYAN}  [1]{C.RESET} {C.WHITE}Zero Rated{C.RESET}")
    print(f"{C.CYAN}  [2]{C.RESET} {C.WHITE}WS Cloudflare Scan{C.RESET}")
    print(f"{C.CYAN}  [3]{C.RESET} {C.WHITE}WS Cloudfront Scan{C.RESET}")
    print(f"{C.WHITE}𓂃[0] {C.RESET} {C.RED}Exit{C.RESET}\n")

def run_script(source, filename):
    path = os.path.join(os.getcwd(), filename)
    with open(path, "w") as f:
        f.write(source)
    try:
        subprocess.run([sys.executable, path])
    except KeyboardInterrupt:
        print(f"\n{C.YELLOW}[!] Interrupted.{C.RESET}")
    except Exception as e:
        print(f"{C.RED}[!] Failed to run: {e}{C.RESET}")

def main():
    os.system("cls" if os.name == "nt" else "clear")
    print_banner()
    print_welcome()

    while True:
        print_menu()
        choice = input(f"{C.BOLD}{C.WHITE}𓂃.OPTION > {C.RESET}").strip()

        if choice == "1":
            run_script(OPTION1_SCRIPT, "_bscx_zero_rated.py")
            input(f"\n{C.GREY}  Press Enter to return to menu...{C.RESET}")
        elif choice == "2":
            run_script(OPTION2_SCRIPT, "_bscx_host_scan.py")
            input(f"\n{C.GREY}  Press Enter to return to menu...{C.RESET}")
        elif choice == "3":
            run_script(OPTION3_SCRIPT, "_bscx_cloudfront_ws.py")
            input(f"\n{C.GREY}  Press Enter to return to menu...{C.RESET}")
        elif choice == "0":
            print(f"\n{C.CYAN}  So you really are GAY (¬_¬){C.RESET}\n")
            break
        else:
            print(f"{C.RED}  [!] Invalid option. Choose 1, 2, 3, or 0.{C.RESET}\n")

if __name__ == "__main__":
    main()
