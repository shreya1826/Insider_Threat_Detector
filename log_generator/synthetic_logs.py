import random
import time
import requests
from datetime import datetime
from faker import Faker

fake = Faker()

BACKEND_URL = "http://localhost:8000"
GENERATION_INTERVAL = 5

USERS = [
    {"id": "emp_001", "name": "Alice Johnson", "role": "Engineer", "risk": "low"},
    {"id": "emp_002", "name": "Bob Smith", "role": "Manager", "risk": "low"},
    {"id": "emp_003", "name": "Charlie Davis", "role": "Finance", "risk": "medium"},
    {"id": "emp_004", "name": "Diana Prince", "role": "HR", "risk": "low"},
    {"id": "emp_005", "name": "Eve Malicious", "role": "Engineer", "risk": "high"},
]

NORMAL_IPS = ["192.168.1.10", "192.168.1.15", "192.168.1.20"]
SUSPICIOUS_IPS = ["185.220.101.50", "91.218.114.77"]

FILES = {
    "engineering": ["/projects/code/main.py", "/projects/docs/architecture.pdf"],
    "finance": ["/finance/payroll_2024.xlsx", "/finance/employee_salaries.csv"],
    "hr": ["/hr/employee_records.xlsx", "/hr/performance_reviews.docx"],
    "general": ["/documents/report.pdf", "/downloads/presentation.pptx"]
}

class SyntheticLogGenerator:
    
    def __init__(self, backend_url):
        self.backend_url = backend_url
        
    def generate_login_log(self, user, is_anomaly=False):
        if is_anomaly:
            hour = random.choice([2, 3, 4])
            ip = random.choice(SUSPICIOUS_IPS)
            location = fake.country()
        else:
            hour = random.randint(8, 18)
            ip = random.choice(NORMAL_IPS)
            location = "India"
        
        timestamp = datetime.now().replace(hour=hour, minute=random.randint(0, 59))
        
        log_data = {
            "user_id": user["id"],
            "timestamp": timestamp.isoformat(),
            "ip_address": ip,
            "location": location,
            "device_id": f"device_{user['id']}",
            "success": True,
            "source": "synthetic"
        }
        
        try:
            requests.post(f"{self.backend_url}/api/logs/login", json=log_data, timeout=2)
            print(f"✅ Login: {user['name']} from {location}")
        except Exception as e:
            print(f"❌ Failed: {e}")
    
    def generate_file_access_log(self, user, is_anomaly=False):
        if is_anomaly and user["risk"] == "high":
            files = FILES["finance"] + FILES["hr"]
            action = "download"
            file_size = random.randint(1000000, 50000000)
        else:
            if user["role"] == "Finance":
                files = FILES["finance"] + FILES["general"]
            elif user["role"] == "HR":
                files = FILES["hr"] + FILES["general"]
            else:
                files = FILES["engineering"] + FILES["general"]
            
            action = random.choice(["read", "write"])
            file_size = random.randint(10000, 500000)
        
        file_path = random.choice(files)
        
        log_data = {
            "user_id": user["id"],
            "file_path": file_path,
            "action": action,
            "file_size": file_size,
            "timestamp": datetime.now().isoformat(),
            "source": "synthetic"
        }
        
        try:
            requests.post(f"{self.backend_url}/api/logs/file-access", json=log_data, timeout=2)
            print(f"📄 File: {user['name']} {action} {file_path.split('/')[-1]}")
        except:
            pass
    
    def generate_usb_log(self, user, is_anomaly=False):
        if is_anomaly and user["risk"] == "high":
            file_size = random.randint(500000000, 2000000000)
            action = "data_transfer"
        else:
            file_size = random.randint(0, 100000000)
            action = random.choice(["connected", "disconnected"])
        
        log_data = {
            "user_id": user["id"],
            "device_id": f"USB_{fake.uuid4()[:8]}",
            "device_name": f"Kingston_{random.randint(1000, 9999)}",
            "action": action,
            "file_size": file_size,
            "timestamp": datetime.now().isoformat(),
            "source": "synthetic"
        }
        
        try:
            requests.post(f"{self.backend_url}/api/logs/usb", json=log_data, timeout=2)
            size_mb = file_size / (1024 * 1024)
            print(f"🔌 USB: {user['name']} {action} ({size_mb:.1f}MB)")
        except:
            pass
    
    def generate_resource_access_log(self, user, is_anomaly=False):
        if is_anomaly and user["role"] == "Engineer":
            resource_type = random.choice(["finance_system", "hr_portal"])
            action = "access_attempt"
        else:
            if user["role"] == "Finance":
                resource_type = "finance_system"
            elif user["role"] == "HR":
                resource_type = "hr_portal"
            else:
                resource_type = "project_management"
            
            action = random.choice(["view", "edit"])
        
        log_data = {
            "user_id": user["id"],
            "role": user["role"],
            "resource_id": f"{resource_type}_{fake.uuid4()[:8]}",
            "resource_type": resource_type,
            "action": action,
            "timestamp": datetime.now().isoformat(),
            "source": "synthetic"
        }
        
        try:
            requests.post(f"{self.backend_url}/api/logs/resource-access", json=log_data, timeout=2)
            print(f"🔐 Resource: {user['name']} {action} {resource_type}")
        except:
            pass
    
    def generate_batch(self):
        for user in USERS:
            is_high_risk = user["risk"] == "high"
            num_activities = random.randint(1, 3)
            
            for _ in range(num_activities):
                activity_type = random.choice(["login", "file", "file", "usb", "resource"])
                is_anomaly = is_high_risk and random.random() < 0.4
                
                if activity_type == "login":
                    self.generate_login_log(user, is_anomaly)
                elif activity_type == "file":
                    self.generate_file_access_log(user, is_anomaly)
                elif activity_type == "usb":
                    self.generate_usb_log(user, is_anomaly)
                elif activity_type == "resource":
                    self.generate_resource_access_log(user, is_anomaly)
                
                time.sleep(0.2)
    
    def run(self):
        print("🏭 Synthetic Log Generator Started")
        print(f"📡 Backend: {self.backend_url}")
        print(f"👥 Simulating {len(USERS)} users")
        print("-" * 50)
        
        try:
            while True:
                print(f"\n🔄 Generating batch at {datetime.now().strftime('%H:%M:%S')}")
                self.generate_batch()
                time.sleep(GENERATION_INTERVAL)
                
        except KeyboardInterrupt:
            print("\n🛑 Generator stopped")

if __name__ == "__main__":
    generator = SyntheticLogGenerator(BACKEND_URL)
    generator.run()