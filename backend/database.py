import psycopg2
from psycopg2.extensions import ISOLATION_LEVEL_AUTOCOMMIT
import os
from dotenv import load_dotenv, find_dotenv
load_dotenv(find_dotenv()) # loads .env from the project root

# Database configuration
DB_CONFIG = {
'host': os.getenv('DB_HOST', 'localhost'),
'database': os.getenv('DB_NAME', 'insider_threat_db'),
'user': os.getenv('DB_USER', 'postgres'),
'password': os.getenv('DB_PASSWORD', ''),
'port': int(os.getenv('DB_PORT', '3000')),
}

def create_tables():
    """Create all necessary tables for the insider threat system"""
    
    conn = psycopg2.connect(**DB_CONFIG)
    conn.set_isolation_level(ISOLATION_LEVEL_AUTOCOMMIT)
    cursor = conn.cursor()
    
    # Login Logs Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS login_logs (
            id SERIAL PRIMARY KEY,
            user_id VARCHAR(50) NOT NULL,
            timestamp TIMESTAMP NOT NULL,
            ip_address VARCHAR(50),
            location VARCHAR(100),
            device_id VARCHAR(100),
            success BOOLEAN DEFAULT TRUE,
            source VARCHAR(20) DEFAULT 'synthetic'
        );
    """)
    
    # File Access Logs Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS file_access_logs (
            id SERIAL PRIMARY KEY,
            user_id VARCHAR(50) NOT NULL,
            file_path TEXT NOT NULL,
            action VARCHAR(20) NOT NULL,
            file_size BIGINT,
            timestamp TIMESTAMP NOT NULL,
            source VARCHAR(20) DEFAULT 'synthetic'
        );
    """)
    
    # Process Logs Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS process_logs (
            id SERIAL PRIMARY KEY,
            user_id VARCHAR(50) NOT NULL,
            process_name VARCHAR(200),
            process_id INTEGER,
            action VARCHAR(20),
            timestamp TIMESTAMP NOT NULL,
            source VARCHAR(20) DEFAULT 'agent'
        );
    """)
    
    # USB Device Logs Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS usb_logs (
            id SERIAL PRIMARY KEY,
            user_id VARCHAR(50) NOT NULL,
            device_id VARCHAR(100),
            device_name VARCHAR(200),
            action VARCHAR(20),
            file_size BIGINT,
            timestamp TIMESTAMP NOT NULL,
            source VARCHAR(20) DEFAULT 'synthetic'
        );
    """)
    
    # HR/Finance Access Logs Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS resource_access_logs (
            id SERIAL PRIMARY KEY,
            user_id VARCHAR(50) NOT NULL,
            role VARCHAR(50),
            resource_id VARCHAR(100),
            resource_type VARCHAR(50),
            action VARCHAR(20),
            timestamp TIMESTAMP NOT NULL,
            source VARCHAR(20) DEFAULT 'synthetic'
        );
    """)
    
    print("✅ All tables created successfully!")
    
    cursor.close()
    conn.close()

def get_connection():
    """Get database connection"""
    return psycopg2.connect(**DB_CONFIG)

if __name__ == "__main__":
    print("🔧 Setting up database...")
    create_tables()