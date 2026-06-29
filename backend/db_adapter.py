import psycopg2
import pandas as pd
from datetime import datetime
import os
from dotenv import load_dotenv

# Load environment variables from project root
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
load_dotenv(os.path.join(project_root, '.env'))

DB_CONFIG = {
    'host': os.getenv('DB_HOST', 'localhost'),
    'database': os.getenv('DB_NAME', 'postgres'),
    'user': os.getenv('DB_USER', 'postgres'),
    'password': os.getenv('DB_PASSWORD', 'postgres'),
    'port': int(os.getenv('DB_PORT', 5432))
}

def get_unified_events():
    """
    Converts your 5 tables into unified events format for ML pipeline.
    Returns DataFrame with columns:
    - employee_id (renamed from user_id)
    - timestamp
    - event_type
    - source_ip
    - dest_ip
    - resource
    - success_flag
    - privilege_change
    - device_id
    """
    conn = psycopg2.connect(**DB_CONFIG)
    
    # Query 1: Login Logs -> LOGIN_SUCCESS/LOGIN_FAIL events
    login_query = """
        SELECT 
            user_id as employee_id,
            timestamp,
            CASE WHEN success = true THEN 'LOGIN_SUCCESS' ELSE 'LOGIN_FAIL' END as event_type,
            ip_address as source_ip,
            '' as dest_ip,
            location as resource,
            CAST(success AS INTEGER) as success_flag,
            0 as privilege_change,
            device_id
        FROM login_logs
    """
    
    # Query 2: File Access Logs -> FILE_READ/FILE_WRITE/FILE_DELETE events
    file_query = """
        SELECT 
            user_id as employee_id,
            timestamp,
            CASE 
                WHEN action IN ('read', 'created') THEN 'FILE_READ'
                WHEN action IN ('write', 'modified') THEN 'FILE_WRITE'
                WHEN action = 'deleted' THEN 'FILE_DELETE'
                WHEN action = 'download' THEN 'FILE_DOWNLOAD'
                ELSE 'FILE_ACCESS'
            END as event_type,
            '' as source_ip,
            '' as dest_ip,
            file_path as resource,
            1 as success_flag,
            0 as privilege_change,
            '' as device_id
        FROM file_access_logs
    """
    
    # Query 3: Process Logs -> PROCESS_START/PROCESS_STOP events
    process_query = """
        SELECT 
            user_id as employee_id,
            timestamp,
            CASE 
                WHEN action = 'started' THEN 'PROCESS_START'
                WHEN action = 'stopped' THEN 'PROCESS_STOP'
                ELSE 'PROCESS_EVENT'
            END as event_type,
            '' as source_ip,
            '' as dest_ip,
            process_name as resource,
            1 as success_flag,
            0 as privilege_change,
            CAST(process_id AS TEXT) as device_id
        FROM process_logs
    """
    
    # Query 4: USB Logs -> DEVICE_CONNECT/DEVICE_DISCONNECT events
    usb_query = """
        SELECT 
            user_id as employee_id,
            timestamp,
            CASE 
                WHEN action = 'connected' THEN 'DEVICE_CONNECT'
                WHEN action = 'disconnected' THEN 'DEVICE_DISCONNECT'
                WHEN action = 'data_transfer' THEN 'DATA_EXFILTRATION'
                ELSE 'DEVICE_EVENT'
            END as event_type,
            '' as source_ip,
            '' as dest_ip,
            device_name as resource,
            1 as success_flag,
            CASE WHEN file_size > 100000000 THEN 1 ELSE 0 END as privilege_change,
            device_id
        FROM usb_logs
    """
    
    # Query 5: Resource Access Logs -> RESOURCE_ACCESS events
    resource_query = """
        SELECT 
            user_id as employee_id,
            timestamp,
            CASE 
                WHEN action = 'access_attempt' THEN 'UNAUTHORIZED_ACCESS'
                ELSE 'RESOURCE_ACCESS'
            END as event_type,
            '' as source_ip,
            '' as dest_ip,
            resource_type as resource,
            CASE WHEN action != 'access_attempt' THEN 1 ELSE 0 END as success_flag,
            CASE WHEN resource_type IN ('finance_system', 'hr_portal') THEN 1 ELSE 0 END as privilege_change,
            resource_id as device_id
        FROM resource_access_logs
    """
    
    # Combine all queries with UNION ALL
    unified_query = f"""
        {login_query}
        UNION ALL
        {file_query}
        UNION ALL
        {process_query}
        UNION ALL
        {usb_query}
        UNION ALL
        {resource_query}
        ORDER BY timestamp
    """
    
    df = pd.read_sql(unified_query, conn)
    conn.close()
    
    print(f"✅ Loaded {len(df)} unified events from database")
    print(f"📊 Event types: {df['event_type'].value_counts().to_dict()}")
    print(f"👥 Unique users: {df['employee_id'].nunique()}")
    
    return df

def save_unified_events_to_csv(output_path='events.csv'):
    """Save unified events to CSV for ML pipeline"""
    df = get_unified_events()
    df.to_csv(output_path, index=False)
    print(f"💾 Saved unified events to {output_path}")
    return df

if __name__ == "__main__":
    df = save_unified_events_to_csv()
    print("\n📋 Sample data:")
    print(df.head(10))