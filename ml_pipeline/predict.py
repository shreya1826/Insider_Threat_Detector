"""
Real-time prediction on new data
"""
import os
import sys
import pandas as pd
import numpy as np
import torch
from joblib import load

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from backend.db_adapter import get_unified_events
from ml_pipeline.insider_threat_pipeline import prepare_events, aggregate_features, SimpleAE, ae_anomaly_scores

# Use absolute path
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)
MODEL_DIR = os.path.join(PROJECT_ROOT, "models")

def load_models():
    """Load trained models"""
    scaler = load(os.path.join(MODEL_DIR, 'scaler.joblib'))
    iso = load(os.path.join(MODEL_DIR, 'isolation_forest.joblib'))
    
    # Load autoencoder
    with open(os.path.join(MODEL_DIR, 'feature_columns.txt'), 'r') as f:
        feature_cols = [line.strip() for line in f.readlines()]
    
    n_features = len(feature_cols)
    ae = SimpleAE(n_features, bottleneck=min(8, n_features//2))
    ae.load_state_dict(torch.load(os.path.join(MODEL_DIR, 'autoencoder.pt')))
    ae.eval()
    
    return scaler, iso, ae, feature_cols

def predict_danger_level(employee_id, days_back=7):
    """
    Predict danger level for a specific employee
    """
    print(f"\n🔍 Analyzing employee: {employee_id}")
    
    # Try to use pre-computed scores first
    scored_file = os.path.join(MODEL_DIR, 'scored_output.csv')
    if os.path.exists(scored_file):
        print(f"📊 Using pre-computed scores from training...")
        scored_df = pd.read_csv(scored_file)
        emp_data = scored_df[scored_df['employee_id'] == employee_id]
        
        if len(emp_data) > 0:
            # Get highest risk period (not just latest)
            highest = emp_data.nlargest(1, 'meta_anomaly_score').iloc[0]
            latest = emp_data.sort_values('period').tail(1).iloc[0]
            
            danger = highest['danger_level']
            meta_score = highest['meta_anomaly_score']
            
            # Determine color indicator
            if meta_score >= 70:
                indicator = '🔴'
            elif meta_score >= 40:
                indicator = '🟡'
            else:
                indicator = '🟢'
            
            print(f"✅ Danger Level: {indicator} {danger} (Score: {meta_score:.1f}/100)")
            print(f"🚨 Highest risk period: {highest['period']}")
            print(f"📅 Latest period: {latest['period']} (Score: {latest['meta_anomaly_score']:.1f}/100)")
            
            return {
                'employee_id': employee_id,
                'danger_level': danger,
                'meta_score': meta_score,
                'max_score': meta_score,
                'latest_score': latest['meta_anomaly_score'],
                'iso_score': highest.get('iso_score', 0),
                'ae_score': highest.get('ae_score', 0),
                'highest_risk_period': str(highest['period']),
                'latest_period': str(latest['period'])
            }
        else:
            print(f"⚠️  Employee {employee_id} not found in scored data")
            return None
    
    # Fallback to real-time prediction if database is available
    try:
        # Load models
        scaler, iso, ae, feature_cols = load_models()
        
        # Get recent data
        df = get_unified_events()
        df = prepare_events(df)
        
        # Filter for this employee and recent days
        from datetime import datetime, timedelta
        cutoff = datetime.now() - timedelta(days=days_back)
        df = df[(df['employee_id'] == employee_id) & (df['timestamp'] >= cutoff)]
        
        if len(df) == 0:
            print(f"⚠️  No recent data found for {employee_id}")
            return None
        
        # Aggregate features
        features = aggregate_features(df, window='day')
        
        if len(features) == 0:
            print(f"⚠️  No features generated for {employee_id}")
            return None
        
        # Prepare features
        X = features[feature_cols].values
        Xs = scaler.transform(X)
        
        # Get predictions
        iso_scores = -iso.decision_function(Xs)
        ae_scores = ae_anomaly_scores(ae, Xs)
        
        # Normalize and scale to 0-100
        iso_norm = (iso_scores - iso_scores.min()) / (iso_scores.max() - iso_scores.min() + 1e-9)
        ae_norm = (ae_scores - ae_scores.min()) / (ae_scores.max() - ae_scores.min() + 1e-9)
        
        meta_score = (0.5 * iso_norm + 0.5 * ae_norm) * 100
        
        # Assign danger level based on 0-100 scale
        avg_score = meta_score.mean()
        if avg_score >= 70:
            danger = 'High'
            indicator = '🔴'
        elif avg_score >= 40:
            danger = 'Medium'
            indicator = '🟡'
        else:
            danger = 'Low'
            indicator = '🟢'
        
        print(f"✅ Danger Level: {indicator} {danger} (Score: {avg_score:.1f}/100)")
        
        return {
            'employee_id': employee_id,
            'danger_level': danger,
            'meta_score': avg_score,
            'iso_score': iso_norm.mean(),
            'ae_score': ae_norm.mean(),
            'days_analyzed': len(features)
        }
    except Exception as e:
        print(f"❌ Database not available: {e}")
        print(f"💡 Run training first or use scored_output.csv")
        return None

def predict_all_users():
    """Predict for all users"""
    print("\n🔍 Analyzing all users...")
    
    # Try to use pre-computed scores first
    scored_file = os.path.join(MODEL_DIR, 'scored_output.csv')
    if os.path.exists(scored_file):
        print(f"📊 Using pre-computed scores from training...")
        scored_df = pd.read_csv(scored_file)
        
        # Get highest risk score per user (not just latest)
        highest = scored_df.loc[scored_df.groupby('employee_id')['meta_anomaly_score'].idxmax()]
        
        print("\n" + "="*60)
        print("🚨 ALL USERS - HIGHEST RISK SCORES")
        print("="*60)
        print(highest[['employee_id','period','meta_anomaly_score','danger_level']].sort_values('meta_anomaly_score', ascending=False).to_string(index=False))
        
        return highest
    
    # Fallback to real-time prediction if database is available
    try:
        df = get_unified_events()
        df = prepare_events(df)
        features = aggregate_features(df, window='day')
        
        scaler, iso, ae, feature_cols = load_models()
        
        X = features[feature_cols].values
        Xs = scaler.transform(X)
        
        iso_scores = -iso.decision_function(Xs)
        ae_scores = ae_anomaly_scores(ae, Xs)
        
        iso_norm = (iso_scores - iso_scores.min()) / (iso_scores.max() - iso_scores.min() + 1e-9)
        ae_norm = (ae_scores - ae_scores.min()) / (ae_scores.max() - ae_scores.min() + 1e-9)
        
        features['meta_score'] = (0.5 * iso_norm + 0.5 * ae_norm) * 100
        
        # Get latest score per user
        latest = features.sort_values('period').groupby('employee_id').tail(1)
        
        def assign_danger(score):
            if score >= 70:
                return 'High'
            elif score >= 40:
                return 'Medium'
            return 'Low'
        
        latest['danger_level'] = latest['meta_score'].apply(assign_danger)
        
        print("\n" + "="*60)
        print("📊 ALL USERS RISK ASSESSMENT")
        print("="*60)
        print(latest[['employee_id','meta_score','danger_level']].sort_values('meta_score', ascending=False).to_string(index=False))
        
        return latest
    except Exception as e:
        print(f"❌ Database not available: {e}")
        print(f"💡 Run training first to generate scored_output.csv")
        return None

if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        employee_id = sys.argv[1]
        predict_danger_level(employee_id)
    else:
        predict_all_users()