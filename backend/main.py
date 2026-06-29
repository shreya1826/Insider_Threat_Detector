from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional
from datetime import datetime
import psycopg2
from database import get_connection

app = FastAPI(title="Insider Threat Detection API")

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Pydantic models for request validation
class LoginLog(BaseModel):
    user_id: str
    timestamp: datetime
    ip_address: Optional[str] = None
    location: Optional[str] = None
    device_id: Optional[str] = None
    success: bool = True
    source: str = "synthetic"

class FileAccessLog(BaseModel):
    user_id: str
    file_path: str
    action: str
    file_size: Optional[int] = None
    timestamp: datetime
    source: str = "synthetic"

class ProcessLog(BaseModel):
    user_id: str
    process_name: str
    process_id: int
    action: str
    timestamp: datetime
    source: str = "agent"

class USBLog(BaseModel):
    user_id: str
    device_id: str
    device_name: Optional[str] = None
    action: str
    file_size: Optional[int] = None
    timestamp: datetime
    source: str = "synthetic"

class ResourceAccessLog(BaseModel):
    user_id: str
    role: str
    resource_id: str
    resource_type: str
    action: str
    timestamp: datetime
    source: str = "synthetic"

# API Endpoints
@app.get("/")
def root():
    return {
        "message": "Insider Threat Detection System API",
        "status": "running",
        "timestamp": datetime.now()
    }

@app.post("/api/logs/login")
def add_login_log(log: LoginLog):
    try:
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO login_logs (user_id, timestamp, ip_address, location, device_id, success, source)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
        """, (log.user_id, log.timestamp, log.ip_address, log.location, log.device_id, log.success, log.source))
        conn.commit()
        cursor.close()
        conn.close()
        return {"status": "success", "message": "Login log added"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/logs/file-access")
def add_file_access_log(log: FileAccessLog):
    try:
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO file_access_logs (user_id, file_path, action, file_size, timestamp, source)
            VALUES (%s, %s, %s, %s, %s, %s)
        """, (log.user_id, log.file_path, log.action, log.file_size, log.timestamp, log.source))
        conn.commit()
        cursor.close()
        conn.close()
        return {"status": "success", "message": "File access log added"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/logs/process")
def add_process_log(log: ProcessLog):
    try:
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO process_logs (user_id, process_name, process_id, action, timestamp, source)
            VALUES (%s, %s, %s, %s, %s, %s)
        """, (log.user_id, log.process_name, log.process_id, log.action, log.timestamp, log.source))
        conn.commit()
        cursor.close()
        conn.close()
        return {"status": "success", "message": "Process log added"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/logs/usb")
def add_usb_log(log: USBLog):
    try:
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO usb_logs (user_id, device_id, device_name, action, file_size, timestamp, source)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
        """, (log.user_id, log.device_id, log.device_name, log.action, log.file_size, log.timestamp, log.source))
        conn.commit()
        cursor.close()
        conn.close()
        return {"status": "success", "message": "USB log added"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/logs/resource-access")
def add_resource_access_log(log: ResourceAccessLog):
    try:
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO resource_access_logs (user_id, role, resource_id, resource_type, action, timestamp, source)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
        """, (log.user_id, log.role, log.resource_id, log.resource_type, log.action, log.timestamp, log.source))
        conn.commit()
        cursor.close()
        conn.close()
        return {"status": "success", "message": "Resource access log added"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/logs/recent")
def get_recent_logs(limit: int = 50):
    """Get recent logs from all tables"""
    try:
        conn = get_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT 'file_access' as type, user_id, file_path as details, action, timestamp, source
            FROM file_access_logs
            ORDER BY timestamp DESC
            LIMIT %s
        """, (limit,))
        
        logs = []
        for row in cursor.fetchall():
            logs.append({
                "type": row[0],
                "user_id": row[1],
                "details": row[2],
                "action": row[3],
                "timestamp": row[4].isoformat(),
                "source": row[5]
            })
        
        cursor.close()
        conn.close()
        return {"logs": logs, "count": len(logs)}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/stats")
def get_stats():
    """Get statistics about collected logs"""
    try:
        conn = get_connection()
        cursor = conn.cursor()
        
        stats = {}
        
        tables = ['login_logs', 'file_access_logs', 'process_logs', 'usb_logs', 'resource_access_logs']
        for table in tables:
            cursor.execute(f"SELECT COUNT(*) FROM {table}")
            stats[table] = cursor.fetchone()[0]
        
        cursor.close()
        conn.close()
        return {"stats": stats, "timestamp": datetime.now()}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/predict/{user_id}")
def predict_user_risk(user_id: str):
    """Get ML prediction for a user"""
    import sys
    sys.path.append('../ml_pipeline')
    from predict import predict_danger_level
    
    try:
        result = predict_danger_level(user_id, days_back=7)
        if result:
            return result
        else:
            raise HTTPException(status_code=404, detail="No recent data for prediction")
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)