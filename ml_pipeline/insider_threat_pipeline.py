"""
insider_threat_pipeline.py - ADAPTED FOR YOUR PROJECT
"""
import os
import sys
import pandas as pd
import numpy as np
from datetime import datetime, timedelta
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
import torch
import torch.nn as nn
from joblib import dump, load

# Add parent directory to path to import db_adapter
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from backend.db_adapter import get_unified_events

# Configuration
# Use absolute path relative to this file's location
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)
OUTPUT_MODEL_DIR = os.path.join(PROJECT_ROOT, "models")
os.makedirs(OUTPUT_MODEL_DIR, exist_ok=True)
AGG_WINDOW = "day"  # 'day' or 'week'

def generate_synthetic_data(num_employees=10, num_days=60):
    """
    Generate synthetic event data for testing/training when database is unavailable.
    Returns DataFrame with columns matching get_unified_events() output.
    """
    np.random.seed(42)
    
    employees = [f"emp_{i:03d}" for i in range(num_employees)]
    event_types = ['LOGIN_SUCCESS', 'LOGIN_FAIL', 'FILE_READ', 'FILE_WRITE', 
                   'FILE_DOWNLOAD', 'FILE_DELETE', 'UNAUTHORIZED_ACCESS', 
                   'DATA_EXFILTRATION', 'DEVICE_CONNECT', 'PROCESS_START']
    resources = [f'/data/file_{i}.txt' for i in range(20)] + [f'/system/resource_{i}' for i in range(10)]
    ips = ['192.168.1.' + str(i) for i in range(10, 30)] + ['10.0.0.' + str(i) for i in range(50, 100)]
    devices = [f'device_{i}' for i in range(5)]
    
    rows = []
    base_date = datetime.now() - timedelta(days=num_days)
    
    for day in range(num_days):
        current_date = base_date + timedelta(days=day)
        for emp in employees:
            # Normal daily events
            num_events = np.random.randint(5, 50)
            for _ in range(num_events):
                hours = np.random.choice([8, 9, 10, 11, 12, 13, 14, 15, 16, 17])
                timestamp = current_date.replace(hour=hours, minute=np.random.randint(0, 60))
                
                event_type = np.random.choice(event_types)
                
                row = {
                    'employee_id': emp,
                    'timestamp': timestamp,
                    'event_type': event_type,
                    'source_ip': np.random.choice(ips),
                    'dest_ip': np.random.choice(ips),
                    'resource': np.random.choice(resources),
                    'success_flag': 1 if np.random.random() > 0.1 else 0,
                    'privilege_change': 1 if event_type in ['UNAUTHORIZED_ACCESS', 'PROCESS_START'] and np.random.random() > 0.8 else 0,
                    'device_id': np.random.choice(devices)
                }
                rows.append(row)
            
            # Anomalies for specific employees (high-risk users)
            if emp in ['emp_003', 'emp_007']:  # Designated "suspicious" employees
                num_anomalies = np.random.randint(2, 8)
                for _ in range(num_anomalies):
                    anomaly_hour = np.random.choice([2, 3, 4, 22, 23])  # Out of hours
                    timestamp = current_date.replace(hour=anomaly_hour, minute=np.random.randint(0, 60))
                    
                    anomaly_type = np.random.choice(['DATA_EXFILTRATION', 'UNAUTHORIZED_ACCESS', 'FILE_DOWNLOAD'])
                    
                    row = {
                        'employee_id': emp,
                        'timestamp': timestamp,
                        'event_type': anomaly_type,
                        'source_ip': np.random.choice(ips[-5:]),  # Suspicious IPs
                        'dest_ip': np.random.choice(ips[-5:]),
                        'resource': np.random.choice(resources[:10]),  # Sensitive resources
                        'success_flag': 1,
                        'privilege_change': 1 if np.random.random() > 0.5 else 0,
                        'device_id': np.random.choice(devices)
                    }
                    rows.append(row)
    
    df = pd.DataFrame(rows)
    df['timestamp'] = pd.to_datetime(df['timestamp'])
    return df.sort_values('timestamp').reset_index(drop=True)

def prepare_events(df):
    """Normalize event data"""
    if not np.issubdtype(df['timestamp'].dtype, np.datetime64):
        df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
    
    df['hour'] = df['timestamp'].dt.hour
    df['weekday'] = df['timestamp'].dt.weekday
    
    # Fill missing values
    for col in ['source_ip', 'dest_ip', 'resource', 'device_id']:
        if col in df.columns:
            df[col] = df[col].fillna('')
    
    df['success_flag'] = df['success_flag'].fillna(0).astype(int)
    df['privilege_change'] = df['privilege_change'].fillna(0).astype(int)
    
    return df

def aggregate_features(df, window='day'):
    """
    Aggregate per employee per day/week
    """
    if window == "day":
        df['period'] = df['timestamp'].dt.floor('D')
    elif window == "week":
        df['period'] = df['timestamp'].dt.to_period('W').apply(lambda r: r.start_time)
    else:
        raise ValueError("Unsupported window")
    
    grp = df.groupby(['employee_id', 'period'])
    
    features = pd.DataFrame()
    features['total_events'] = grp.size()
    features['unique_resources'] = grp['resource'].nunique()
    features['unique_src_ips'] = grp['source_ip'].nunique()
    features['failed_logins'] = grp.apply(lambda g: (g['event_type']=='LOGIN_FAIL').sum())
    features['successful_logins'] = grp.apply(lambda g: (g['event_type']=='LOGIN_SUCCESS').sum())
    features['file_reads'] = grp.apply(lambda g: (g['event_type']=='FILE_READ').sum())
    features['file_writes'] = grp.apply(lambda g: (g['event_type']=='FILE_WRITE').sum())
    features['file_downloads'] = grp.apply(lambda g: (g['event_type']=='FILE_DOWNLOAD').sum())
    features['data_exfiltration'] = grp.apply(lambda g: (g['event_type']=='DATA_EXFILTRATION').sum())
    features['unauthorized_access'] = grp.apply(lambda g: (g['event_type']=='UNAUTHORIZED_ACCESS').sum())
    features['device_connects'] = grp.apply(lambda g: (g['event_type']=='DEVICE_CONNECT').sum())
    features['device_changes'] = grp['device_id'].nunique()
    features['privilege_changes'] = grp['privilege_change'].sum()
    
    # Out-of-hours activity (0-6 AM or 10 PM-midnight)
    features['ooh_activity'] = grp.apply(lambda g: g[(g['hour']<6) | (g['hour']>=22)].shape[0])
    
    # Weekend activity
    features['weekend_frac'] = grp.apply(lambda g: ((g['weekday']>=5).sum()) / max(1, len(g)))
    
    features = features.reset_index()
    
    # Compute rolling baselines per employee
    features = features.sort_values(['employee_id','period'])
    baseline_cols = ['total_events','unique_resources','failed_logins','file_downloads',
                     'data_exfiltration','device_changes','ooh_activity','unauthorized_access']
    
    out_rows = []
    for emp, emp_df in features.groupby('employee_id'):
        emp_df = emp_df.copy()
        for c in baseline_cols:
            emp_df[f'{c}_rolling_mean'] = emp_df[c].shift(1).rolling(window=7, min_periods=1).mean()
            emp_df[f'{c}_rolling_std'] = emp_df[c].shift(1).rolling(window=7, min_periods=1).std().fillna(0.0)
            emp_df[f'{c}_zscore'] = (emp_df[c] - emp_df[f'{c}_rolling_mean']) / (emp_df[f'{c}_rolling_std'] + 1e-6)
        out_rows.append(emp_df)
    
    features = pd.concat(out_rows, ignore_index=True)
    features.fillna(0, inplace=True)
    
    # Additional risk indicators
    features['risk_score_basic'] = (
        features['failed_logins'] * 2 +
        features['file_downloads'] * 1.5 +
        features['data_exfiltration'] * 5 +
        features['unauthorized_access'] * 3 +
        features['ooh_activity'] * 1.2
    )
    
    return features

# Autoencoder (same as provided)
class SimpleAE(nn.Module):
    def __init__(self, n_features, bottleneck=8):
        super().__init__()
        hidden_size = max(16, n_features)
        self.encoder = nn.Sequential(
            nn.Linear(n_features, hidden_size),
            nn.ReLU(),
            nn.Linear(hidden_size, bottleneck),
            nn.ReLU()
        )
        self.decoder = nn.Sequential(
            nn.Linear(bottleneck, hidden_size),
            nn.ReLU(),
            nn.Linear(hidden_size, n_features)
        )
    
    def forward(self, x):
        z = self.encoder(x)
        return self.decoder(z)

def train_autoencoder(X, epochs=50, batch_size=64, lr=1e-3, device='cpu'):
    torch.manual_seed(42)
    X_t = torch.tensor(X.astype(np.float32))
    n_features = X.shape[1]
    ae = SimpleAE(n_features, bottleneck=min(8, n_features//2)).to(device)
    opt = torch.optim.Adam(ae.parameters(), lr=lr)
    loss_fn = nn.MSELoss()
    ds = torch.utils.data.TensorDataset(X_t)
    loader = torch.utils.data.DataLoader(ds, batch_size=batch_size, shuffle=True)
    
    ae.train()
    for ep in range(epochs):
        epoch_loss = 0.0
        for (batch,) in loader:
            batch = batch.to(device)
            rec = ae(batch)
            loss = loss_fn(rec, batch)
            opt.zero_grad()
            loss.backward()
            opt.step()
            epoch_loss += loss.item() * batch.size(0)
        if (ep + 1) % 10 == 0:
            print(f"Epoch {ep+1}/{epochs}, Loss: {epoch_loss/len(X):.4f}")
    
    return ae

def ae_anomaly_scores(ae, X, device='cpu'):
    ae.eval()
    with torch.no_grad():
        Xt = torch.tensor(X.astype(np.float32)).to(device)
        rec = ae(Xt).cpu().numpy()
    mse = np.mean((X - rec)**2, axis=1)
    return mse

def build_and_save_pipeline(features_df):
    """Train and save all models"""
    
    # Select feature columns (exclude identifiers)
    exclude_cols = ['employee_id', 'period']
    feature_cols = [c for c in features_df.columns if c not in exclude_cols]
    
    X = features_df[feature_cols].values
    
    print(f"\n🔧 Training models on {len(X)} samples with {len(feature_cols)} features...")
    
    # Scale features
    scaler = StandardScaler()
    Xs = scaler.fit_transform(X)
    
    # 1) Isolation Forest
    print("\n🌲 Training Isolation Forest...")
    iso = IsolationForest(n_estimators=200, contamination=0.05, random_state=42, n_jobs=-1)
    iso.fit(Xs)
    iso_scores = -iso.decision_function(Xs)
    
    # 2) Autoencoder
    print("\n🧠 Training Autoencoder...")
    device = 'cuda' if torch.cuda.is_available() else 'cpu'
    print(f"Using device: {device}")
    ae = train_autoencoder(Xs, epochs=50, batch_size=128, lr=1e-3, device=device)
    ae_scores = ae_anomaly_scores(ae, Xs, device=device)
    
    # Normalize scores to 0-1 range first
    iso_norm = (iso_scores - iso_scores.min()) / (iso_scores.max() - iso_scores.min() + 1e-9)
    ae_norm = (ae_scores - ae_scores.min()) / (ae_scores.max() - ae_scores.min() + 1e-9)
    
    # Combine and scale to 0-100
    meta_score_normalized = 0.5 * iso_norm + 0.5 * ae_norm
    meta_score_100 = meta_score_normalized * 100
    
    features_df['iso_score'] = iso_norm * 100
    features_df['ae_score'] = ae_norm * 100
    features_df['meta_anomaly_score'] = meta_score_100
    
    # Danger level assignment based on 0-100 scale
    # Low: 0-39, Medium: 40-69, High: 70-100
    def assign_danger_level(score):
        if score >= 70:
            return 'High'
        elif score >= 40:
            return 'Medium'
        else:
            return 'Low'
    
    features_df['danger_level'] = features_df['meta_anomaly_score'].apply(assign_danger_level)
    features_df['danger_confidence'] = features_df['meta_anomaly_score']
    
    # Save models
    print("\n💾 Saving models...")
    dump(scaler, os.path.join(OUTPUT_MODEL_DIR, 'scaler.joblib'))
    dump(iso, os.path.join(OUTPUT_MODEL_DIR, 'isolation_forest.joblib'))
    torch.save(ae.state_dict(), os.path.join(OUTPUT_MODEL_DIR, 'autoencoder.pt'))
    
    # Save feature column names for later use
    with open(os.path.join(OUTPUT_MODEL_DIR, 'feature_columns.txt'), 'w') as f:
        f.write('\n'.join(feature_cols))
    
    # Save scored output
    output_path = os.path.join(OUTPUT_MODEL_DIR, 'scored_output.csv')
    features_df.to_csv(output_path, index=False)
    
    print(f"✅ Models saved to {OUTPUT_MODEL_DIR}")
    print(f"✅ Scored output saved to {output_path}")
    
    return features_df, scaler, iso, ae

def main():
    """Main training pipeline"""
    print("="*60)
    print("🛡️  INSIDER THREAT DETECTION - ML TRAINING PIPELINE")
    print("="*60)
    
    # Load data from database
    print("\n📊 Loading events from database...")
    try:
        df = get_unified_events()
        print(f"✅ Loaded {len(df)} events from database")
    except Exception as e:
        print(f"ℹ️  Database not available (PostgreSQL not running)")
        print("⚠️  Using synthetic training data instead...")
        df = generate_synthetic_data(num_employees=10, num_days=60)
        print(f"✅ Generated {len(df)} synthetic events for training")
    
    if len(df) < 100:
        print(f"⚠️  Warning: Only {len(df)} events found. Need more data for good training!")
        print("💡 Let the system run for a while to collect more logs")
    
    # Prepare and aggregate
    print("\n🔧 Preparing features...")
    df = prepare_events(df)
    features = aggregate_features(df, window=AGG_WINDOW)
    
    print(f"✅ Created {len(features)} feature rows")
    print(f"👥 Covering {features['employee_id'].nunique()} employees")
    
    # Train models
    scored_df, scaler, iso, ae = build_and_save_pipeline(features)
    
    # Show results
    print("\n"+"="*60)
    print("🚨 TOP 10 MOST SUSPICIOUS USERS")
    print("="*60)
    top = scored_df.sort_values('meta_anomaly_score', ascending=False).head(10)
    print(top[['employee_id','period','meta_anomaly_score','danger_level']].to_string(index=False))
    
    # Summary by danger level
    print("\n"+"="*60)
    print("📊 DANGER LEVEL DISTRIBUTION")
    print("="*60)
    print(scored_df['danger_level'].value_counts())
    
    print("\n✅ Training complete!")

if __name__ == '__main__':
    main()