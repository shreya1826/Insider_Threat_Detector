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

# Configuration
BACKEND_URL = "http://localhost:8000"
USER_ID = getpass.getuser()
POLL_INTERVAL = 5

class FileMonitor(FileSystemEventHandler):
    """Monitors file system changes"""
    
    def __init__(self, backend_url, user_id):
        self.backend_url = backend_url
        self.user_id = user_id
        
    def send_log(self, file_path, action):
        try:
            file_size = os.path.getsize(file_path) if os.path.exists(file_path) else 0
        except:
            file_size = 0
            
        log_data = {
            "user_id": self.user_id,
            "file_path": file_path,
            "action": action,
            "file_size": file_size,
            "timestamp": datetime.now().isoformat(),
            "source": "agent"
        }
        
        try:
            response = requests.post(f"{self.backend_url}/api/logs/file-access", json=log_data, timeout=2)
            if response.status_code == 200:
                print(f"📄 File {action}: {os.path.basename(file_path)}")
        except Exception as e:
            print(f"❌ Failed to send file log: {e}")
    
    def on_created(self, event):
        if not event.is_directory:
            self.send_log(event.src_path, "created")
    
    def on_modified(self, event):
        if not event.is_directory:
            self.send_log(event.src_path, "modified")
    
    def on_deleted(self, event):
        if not event.is_directory:
            self.send_log(event.src_path, "deleted")

class SystemAgent:
    """Main agent that monitors system activities"""
    
    def __init__(self, backend_url, user_id):
        self.backend_url = backend_url
        self.user_id = user_id
        self.monitored_processes = set()
        self.connected_usb_devices = set()
        
    def send_login_event(self):
        """Send login event on agent start"""
        log_data = {
            "user_id": self.user_id,
            "timestamp": datetime.now().isoformat(),
            "ip_address": self.get_local_ip(),
            "location": platform.node(),
            "device_id": self.get_device_id(),
            "success": True,
            "source": "agent"
        }
        
        try:
            response = requests.post(f"{self.backend_url}/api/logs/login", json=log_data, timeout=2)
            if response.status_code == 200:
                print(f"✅ Login event sent for user: {self.user_id}")
        except Exception as e:
            print(f"❌ Failed to send login event: {e}")
    
    def get_local_ip(self):
        """Get local IP address"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except:
            return "127.0.0.1"
    
    def get_device_id(self):
        """Get unique device identifier"""
        return f"{platform.system()}_{platform.node()}"
    
    def monitor_processes(self):
        """Monitor running processes and detect new ones"""
        current_processes = set()
        
        for proc in psutil.process_iter(['pid', 'name']):
            try:
                proc_name = proc.info['name']
                proc_id = proc.info['pid']
                proc_key = f"{proc_name}_{proc_id}"
                current_processes.add(proc_key)
                
                if proc_key not in self.monitored_processes:
                    self.send_process_log(proc_name, proc_id, "started")
                    
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        
        stopped = self.monitored_processes - current_processes
        for proc_key in stopped:
            proc_name, proc_id = proc_key.rsplit('_', 1)
            self.send_process_log(proc_name, int(proc_id), "stopped")
        
        self.monitored_processes = current_processes
    
    def send_process_log(self, process_name, process_id, action):
        """Send process log to backend"""
        log_data = {
            "user_id": self.user_id,
            "process_name": process_name,
            "process_id": process_id,
            "action": action,
            "timestamp": datetime.now().isoformat(),
            "source": "agent"
        }
        
        try:
            response = requests.post(f"{self.backend_url}/api/logs/process", json=log_data, timeout=2)
            if response.status_code == 200:
                print(f"🔄 Process {action}: {process_name} (PID: {process_id})")
        except Exception as e:
            pass
    
    def monitor_usb_devices(self):
        """Monitor USB device connections"""
        current_devices = set()
        
        for partition in psutil.disk_partitions():
            if 'removable' in partition.opts.lower() or partition.fstype:
                device_key = f"{partition.device}"
                current_devices.add(device_key)
                
                if device_key not in self.connected_usb_devices:
                    self.send_usb_log(device_key, partition.mountpoint, "connected")
        
        disconnected = self.connected_usb_devices - current_devices
        for device_key in disconnected:
            self.send_usb_log(device_key, "unknown", "disconnected")
        
        self.connected_usb_devices = current_devices
    
    def send_usb_log(self, device_id, device_name, action):
        """Send USB log to backend"""
        log_data = {
            "user_id": self.user_id,
            "device_id": device_id,
            "device_name": device_name,
            "action": action,
            "file_size": 0,
            "timestamp": datetime.now().isoformat(),
            "source": "agent"
        }
        
        try:
            response = requests.post(f"{self.backend_url}/api/logs/usb", json=log_data, timeout=2)
            if response.status_code == 200:
                print(f"🔌 USB {action}: {device_name}")
        except Exception as e:
            pass
    
    def run(self):
        """Main agent loop"""
        print(f"🚀 System Agent Started")
        print(f"👤 Monitoring user: {self.user_id}")
        print(f"💻 Device: {self.get_device_id()}")
        print(f"🌐 IP: {self.get_local_ip()}")
        print(f"📡 Backend: {self.backend_url}")
        print("-" * 50)
        
        self.send_login_event()
        
        documents_path = os.path.expanduser("~/Documents")
        if os.path.exists(documents_path):
            file_handler = FileMonitor(self.backend_url, self.user_id)
            observer = Observer()
            observer.schedule(file_handler, documents_path, recursive=True)
            observer.start()
            print(f"📁 Monitoring files in: {documents_path}")
        else:
            observer = None
            print("⚠️ Documents folder not found")
        
        try:
            while True:
                self.monitor_processes()
                self.monitor_usb_devices()
                time.sleep(POLL_INTERVAL)
                
        except KeyboardInterrupt:
            print("\n🛑 Agent stopped")
            if observer:
                observer.stop()
                observer.join()

if __name__ == "__main__":
    agent = SystemAgent(BACKEND_URL, USER_ID)
    agent.run()