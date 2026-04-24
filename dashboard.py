from flask import Flask, render_template, jsonify
import threading
import time
from data_generator import generate_session
from detector import ChargingAnomalyDetector

app = Flask(__name__)
detector = ChargingAnomalyDetector()
current_status = {
    'status': 'INITIALIZING',
    'alert': 'Loading...',
    'power': 0,
    'temp': 0,
    'packet_loss': 0,
    'confidence': 0,
    'attack_type': 'None',
    'timestamp': '--:--:--'
}

def train_detector():
    '''Train AI model on normal data'''
    print('Training AI detector on normal charging patterns...')
    normal_data = []
    for _ in range(500):
        data, _ = generate_session(attack_prob=0)
        normal_data.append(data)
    
    result = detector.train(normal_data)
    print(f'✓ {result}')
    return True

def simulate_charging():
    '''Background thread: generates data and runs detection'''
    while True:
        if not detector.is_trained:
            time.sleep(1)
            continue
        
        session_data, attack_type = generate_session(attack_prob=0.15)
        label, confidence, detected_attack = detector.detect(session_data)
        
        current_status.update({
            'status': label,
            'alert': '⚠️ ATTACK DETECTED!' if label == 'ANOMALY' else '✓ Safe',
            'power': session_data['power_draw'],
            'temp': session_data['temp_sensor'],
            'packet_loss': session_data['packet_loss'],
            'confidence': confidence,
            'attack_type': detected_attack if label == 'ANOMALY' else 'None',
            'timestamp': time.strftime('%H:%M:%S')
        })
        
        time.sleep(2)

@app.route('/')
def index():
    return render_template('dashboard.html')

@app.route('/api/status')
def get_status():
    return jsonify(current_status)

if __name__ == '__main__':
    print('🔋 Starting EV Security Agent...')
    
    # Train the detector first
    train_detector()
    
    # Start simulation thread
    threading.Thread(target=simulate_charging, daemon=True).start()
    
    print('✓ Dashboard running at http://localhost:5000')
    print('Press Ctrl+C to stop')
    app.run(debug=False, port=5000)
