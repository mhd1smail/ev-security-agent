from sklearn.ensemble import IsolationForest
import pandas as pd

class ChargingAnomalyDetector:
    def __init__(self):
        self.model = IsolationForest(contamination=0.1, random_state=42, n_estimators=100)
        self.is_trained = False
        self.feature_cols = ['power_draw', 'voltage', 'current', 'temp_sensor', 'fod_status', 'packet_loss', 'latency_ms']
    
    def train(self, normal_data_list):
        '''Train on list of normal session dicts'''
        df = pd.DataFrame(normal_data_list)
        X = df[self.feature_cols]
        self.model.fit(X)
        self.is_trained = True
        return f'Trained on {len(df)} normal sessions'
    
    def detect(self, session_data):
        '''Returns: (label, confidence, attack_type)'''
        if not self.is_trained:
            return 'NOT_TRAINED', 0, 'UNKNOWN'
        
        df = pd.DataFrame([session_data])
        X = df[self.feature_cols]
        
        prediction = self.model.predict(X)[0]
        score = self.model.score_samples(X)[0]
        
        attack_type = 'UNKNOWN'
        if prediction == -1:
            if session_data['packet_loss'] > 30:
                attack_type = 'WiFi DoS'
            elif session_data['fod_status'] == 1 and session_data['temp_sensor'] > 60:
                attack_type = 'FOD Spoofing'
            else:
                attack_type = 'Anomaly'
            confidence = min(abs(score) * 100, 99)
            return 'ANOMALY', round(confidence, 2), attack_type
        else:
            confidence = min((1 - abs(score)) * 100, 99)
            return 'NORMAL', round(confidence, 2), 'None'
