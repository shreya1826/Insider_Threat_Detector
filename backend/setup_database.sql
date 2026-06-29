-- Database setup for Insider Threat Detection System
-- Run this script to create all required tables

-- Table 1: Login Logs
CREATE TABLE IF NOT EXISTS login_logs (
    id SERIAL PRIMARY KEY,
    user_id VARCHAR(50) NOT NULL,
    timestamp TIMESTAMP NOT NULL,
    ip_address VARCHAR(50),
    location VARCHAR(100),
    device_id VARCHAR(50),
    success BOOLEAN DEFAULT TRUE,
    source VARCHAR(50) DEFAULT 'agent'
);

-- Table 2: File Access Logs
CREATE TABLE IF NOT EXISTS file_access_logs (
    id SERIAL PRIMARY KEY,
    user_id VARCHAR(50) NOT NULL,
    file_path TEXT NOT NULL,
    action VARCHAR(50) NOT NULL,
    file_size BIGINT,
    timestamp TIMESTAMP NOT NULL,
    source VARCHAR(50) DEFAULT 'agent'
);

-- Table 3: Process Logs
CREATE TABLE IF NOT EXISTS process_logs (
    id SERIAL PRIMARY KEY,
    user_id VARCHAR(50) NOT NULL,
    process_name VARCHAR(255) NOT NULL,
    process_id INTEGER NOT NULL,
    action VARCHAR(50) NOT NULL,
    timestamp TIMESTAMP NOT NULL,
    source VARCHAR(50) DEFAULT 'agent'
);

-- Table 4: USB Activity Logs
CREATE TABLE IF NOT EXISTS usb_logs (
    id SERIAL PRIMARY KEY,
    user_id VARCHAR(50) NOT NULL,
    device_id VARCHAR(100) NOT NULL,
    device_name VARCHAR(255),
    action VARCHAR(50) NOT NULL,
    file_size BIGINT DEFAULT 0,
    timestamp TIMESTAMP NOT NULL,
    source VARCHAR(50) DEFAULT 'agent'
);

-- Table 5: Resource Access Logs
CREATE TABLE IF NOT EXISTS resource_access_logs (
    id SERIAL PRIMARY KEY,
    user_id VARCHAR(50) NOT NULL,
    role VARCHAR(50),
    resource_id VARCHAR(100) NOT NULL,
    resource_type VARCHAR(100) NOT NULL,
    action VARCHAR(50) NOT NULL,
    timestamp TIMESTAMP NOT NULL,
    source VARCHAR(50) DEFAULT 'synthetic'
);

-- Create indexes for better performance
CREATE INDEX IF NOT EXISTS idx_login_logs_user_id ON login_logs(user_id);
CREATE INDEX IF NOT EXISTS idx_login_logs_timestamp ON login_logs(timestamp);
CREATE INDEX IF NOT EXISTS idx_file_access_user_id ON file_access_logs(user_id);
CREATE INDEX IF NOT EXISTS idx_file_access_timestamp ON file_access_logs(timestamp);
CREATE INDEX IF NOT EXISTS idx_process_logs_user_id ON process_logs(user_id);
CREATE INDEX IF NOT EXISTS idx_process_logs_timestamp ON process_logs(timestamp);
CREATE INDEX IF NOT EXISTS idx_usb_logs_user_id ON usb_logs(user_id);
CREATE INDEX IF NOT EXISTS idx_usb_logs_timestamp ON usb_logs(timestamp);
CREATE INDEX IF NOT EXISTS idx_resource_access_user_id ON resource_access_logs(user_id);
CREATE INDEX IF NOT EXISTS idx_resource_access_timestamp ON resource_access_logs(timestamp);

-- Display success message
SELECT 'Database tables created successfully!' AS status;
