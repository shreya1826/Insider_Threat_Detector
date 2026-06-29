import os
import time
import psutil
import platform
import requests
from datetime import datetime
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import getpass
import socket
import hashlib
from typing import Dict, Tuple, Set

# Configuration
BACKEND_URL = "http://localhost:8000"
USER_ID = getpass.getuser()
POLL_INTERVAL = 5  # seconds

# Ignore rules
IGNORE_DIR_NAMES = {".git", "__pycache__", ".venv", "venv", "node_modules", ".vscode"}
IGNORE_FILE_SUFFIXES = (".tmp", ".swp", ".swx", ".DS_Store", "~", ".part", ".crdownload")


def is_ignored_path(path: str, root: str) -> bool:
    try:
        ap = os.path.abspath(path)
        root = os.path.abspath(root)
        if not ap.startswith(root):
            return True
        parts = ap[len(root):].split(os.sep)
        for p in parts:
            if not p:
                continue
            if p in IGNORE_DIR_NAMES:
                return True
        if ap.endswith(IGNORE_FILE_SUFFIXES):
            return True
        return False
    except Exception:
        return True


def safe_get_stat(path: str):
    try:
        return os.stat(path)
    except Exception:
        return None


def file_sha256(path: str, max_bytes: int = 8 * 1024 * 1024) -> str:
    """
    Compute a bounded SHA-256 hash to avoid huge cost on very large files.
    Reads up to max_bytes; good enough to detect real edits vs just open.
    """
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            remaining = max_bytes
            while remaining > 0:
                chunk = f.read(min(65536, remaining))
                if not chunk:
                    break
                h.update(chunk)
                remaining -= len(chunk)
        return h.hexdigest()
    except Exception:
        return ""


class FileMonitor(FileSystemEventHandler):
    """
    Monitors file system changes under root_dir and emits:
    - created
    - write (only when content changed, not just open)
    - deleted
    - moved
    """

    def __init__(self, backend_url: str, user_id: str, root_dir: str):
        self.backend_url = backend_url
        self.user_id = user_id
        self.root_dir = os.path.abspath(root_dir)
        # Cache: path -> (size, mtime, partial_hash)
        self._cache: Dict[str, Tuple[int, float, str]] = {}

    def send_file_log(self, file_path: str, action: str, file_size: int = 0):
        data = {
            "user_id": self.user_id,
            "file_path": file_path,
            "action": action,
            "file_size": file_size,
            "timestamp": datetime.now().isoformat(),
            "source": "agent",
        }
        try:
            r = requests.post(f"{self.backend_url}/api/logs/file-access", json=data, timeout=2)
            if r.status_code == 200:
                print(f"📄 File {action}: {os.path.basename(file_path)}")
        except Exception as e:
            print(f"❌ Failed to send file log ({action}): {e}")

    def _update_cache(self, path: str):
        st = safe_get_stat(path)
        if not st:
            self._cache.pop(path, None)
            return None
        # Only hash relatively small files or first N MB to keep things snappy
        h = file_sha256(path)
        entry = (st.st_size, st.st_mtime, h)
        self._cache[path] = entry
        return entry

    def _get_cached(self, path: str):
        return self._cache.get(path)

    def on_created(self, event):
        if event.is_directory:
            return
        path = os.path.abspath(event.src_path)
        if is_ignored_path(path, self.root_dir):
            return
        st = safe_get_stat(path)
        size = st.st_size if st else 0
        self._update_cache(path)
        self.send_file_log(path, "created", size)

    def on_deleted(self, event):
        if event.is_directory:
            return
        path = os.path.abspath(event.src_path)
        if is_ignored_path(path, self.root_dir):
            return
        # Remove from cache and emit deleted
        self._cache.pop(path, None)
        self.send_file_log(path, "deleted", 0)

    def on_moved(self, event):
        if event.is_directory:
            return
        src = os.path.abspath(event.src_path)
        dest = os.path.abspath(event.dest_path)
        # Handle cache move
        if src in self._cache:
            self._cache[dest] = self._cache.pop(src)
        if not is_ignored_path(dest, self.root_dir):
            st = safe_get_stat(dest)
            size = st.st_size if st else 0
            self.send_file_log(dest, "moved", size)

    def on_modified(self, event):
        """
        Only log 'write' if content changed (size or hash differs).
        This avoids logging when a file is merely opened.
        """
        if event.is_directory:
            return
        path = os.path.abspath(event.src_path)
        if is_ignored_path(path, self.root_dir):
            return

        st = safe_get_stat(path)
        if not st:
            # File might have been removed quickly; treat as gone
            self._cache.pop(path, None)
            return

        prev = self._get_cached(path)
        # Always refresh cache (compute hash within limits)
        current = (st.st_size, st.st_mtime, file_sha256(path))

        # Decide if it's a real content change
        if not prev:
            # First time seeing it as modified, compare with cache after storing
            self._cache[path] = current
            # Treat as change to be safe (could be editor temp-write)
            self.send_file_log(path, "write", st.st_size)
            return

        size_changed = current[0] != prev[0]
        mtime_changed = current[1] != prev[1]
        hash_changed = (current[2] and prev[2] and current[2] != prev[2])

        # Heuristic: require size change OR hash change; mtime alone is ignored
        if size_changed or hash_changed:
            self._cache[path] = current
            self.send_file_log(path, "write", st.st_size)
        else:
            # Update cache to reflect any metadata changes without logging
            self._cache[path] = current


class SystemAgent:
    """Main agent that monitors system activities and file reads/writes."""

    def __init__(self, backend_url: str, user_id: str):
        self.backend_url = backend_url
        self.user_id = user_id
        self.monitored_processes: Set[str] = set()
        self.connected_usb_devices: Set[str] = set()
        # Track files currently open by any process (to emit 'read' once per open)
        self.open_files_seen: Set[str] = set()
        self.root_dir = os.path.expanduser("~/Documents")

    def send_login_event(self):
        log_data = {
            "user_id": self.user_id,
            "timestamp": datetime.now().isoformat(),
            "ip_address": self.get_local_ip(),
            "location": platform.node(),
            "device_id": self.get_device_id(),
            "success": True,
            "source": "agent",
        }
        try:
            r = requests.post(f"{self.backend_url}/api/logs/login", json=log_data, timeout=2)
            if r.status_code == 200:
                print(f"✅ Login event sent for user: {self.user_id}")
        except Exception as e:
            print(f"❌ Failed to send login event: {e}")

    def get_local_ip(self):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except Exception:
            return "127.0.0.1"

    def get_device_id(self):
        return f"{platform.system()}_{platform.node()}"
    
    def monitor_processes(self):
        """Monitor process start/stop events (unchanged behavior)."""
        current_processes = set()
        for proc in psutil.process_iter(["pid", "name"]):
            try:
                proc_name = proc.info["name"]
                proc_id = proc.info["pid"]
                key = f"{proc_name}_{proc_id}"
                current_processes.add(key)
                if key not in self.monitored_processes:
                    self.send_process_log(proc_name, proc_id, "started")
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        # detect stopped
        for key in self.monitored_processes - current_processes:
            proc_name, proc_id = key.rsplit("_", 1)
            self.send_process_log(proc_name, int(proc_id), "stopped")

        self.monitored_processes = current_processes

    def send_process_log(self, process_name, process_id, action):
        log_data = {
            "user_id": self.user_id,
            "process_name": process_name,
            "process_id": process_id,
            "action": action,
            "timestamp": datetime.now().isoformat(),
            "source": "agent",
        }
        try:
            r = requests.post(f"{self.backend_url}/api/logs/process", json=log_data, timeout=2)
            if r.status_code == 200:
                print(f"🔄 Process {action}: {process_name} (PID: {process_id})")
        except Exception:
            pass

    def monitor_usb_devices(self):
        current_devices = set()
        for p in psutil.disk_partitions():
            try:
                if "removable" in (p.opts or "").lower() or p.fstype:
                    key = f"{p.device}"
                    current_devices.add(key)
                    if key not in self.connected_usb_devices:
                        self.send_usb_log(key, p.mountpoint, "connected")
            except Exception:
                continue

        for key in self.connected_usb_devices - current_devices:
            self.send_usb_log(key, "unknown", "disconnected")

        self.connected_usb_devices = current_devices

    def send_usb_log(self, device_id, device_name, action):
        log_data = {
            "user_id": self.user_id,
            "device_id": device_id,
            "device_name": device_name,
            "action": action,
            "file_size": 0,
            "timestamp": datetime.now().isoformat(),
            "source": "agent",
        }
        try:
            r = requests.post(f"{self.backend_url}/api/logs/usb", json=log_data, timeout=2)
            if r.status_code == 200:
                print(f"🔌 USB {action}: {device_name}")
        except Exception:
            pass

    def monitor_file_reads(self):
        """
        Approximate 'read' events: when a new file handle appears under root_dir,
        emit a 'read' once. This avoids logging 'modified' for mere opens.
        """
        if not os.path.isdir(self.root_dir):
            return

        root = os.path.abspath(self.root_dir)
        current_open: Set[str] = set()

        for proc in psutil.process_iter(["pid", "name"]):
            try:
                for of in proc.open_files():
                    path = os.path.abspath(of.path)
                    if not path or not os.path.isfile(path):
                        continue
                    if not path.startswith(root):
                        continue
                    if is_ignored_path(path, root):
                        continue
                    current_open.add(path)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
            except Exception:
                continue

        # New opens
        for path in current_open - self.open_files_seen:
            st = safe_get_stat(path)
            size = st.st_size if st else 0
            # Send 'read' event
            self._send_file_access("read", path, size)

        self.open_files_seen = current_open

    def _send_file_access(self, action: str, path: str, size: int):
        data = {
            "user_id": self.user_id,
            "file_path": path,
            "action": action,
            "file_size": size,
            "timestamp": datetime.now().isoformat(),
            "source": "agent",
        }
        try:
            r = requests.post(f"{self.backend_url}/api/logs/file-access", json=data, timeout=2)
            if r.status_code == 200:
                print(f"📄 File {action}: {os.path.basename(path)}")
        except Exception:
            pass

    def run(self):
        print(f"🚀 System Agent Started")
        print(f"👤 Monitoring user: {self.user_id}")
        print(f"💻 Device: {self.get_device_id()}")
        print(f"🌐 IP: {self.get_local_ip()}")
        print(f"📡 Backend: {self.backend_url}")
        print("-" * 50)

        self.send_login_event()

        if os.path.exists(self.root_dir):
            handler = FileMonitor(self.backend_url, self.user_id, self.root_dir)
            observer = Observer()
            observer.schedule(handler, self.root_dir, recursive=True)
            observer.start()
            print(f"📁 Monitoring files in: {self.root_dir}")
        else:
            observer = None
            print("⚠️ Documents folder not found")

        try:
            while True:
                self.monitor_processes()
                self.monitor_usb_devices()
                self.monitor_file_reads()  # emit 'read' for newly opened files
                time.sleep(POLL_INTERVAL)
        except KeyboardInterrupt:
            print("\n🛑 Agent stopped")
            if observer:
                observer.stop()
                observer.join()


if __name__ == "__main__":
    agent = SystemAgent(BACKEND_URL, USER_ID)
    agent.run()