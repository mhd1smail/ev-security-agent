from flask import Flask, render_template, jsonify, request
import threading
import time
from data_generator import generate_normal_session, generate_fod_attack, generate_dos_attack
from detector import ChargingAnomalyDetector
from arp_detector import ARPSpoofDetector

app = Flask(__name__)
charging_detector = ChargingAnomalyDetector()
arp_detector = ARPSpoofDetector()

# Global state
current_status = {
    'status': 'INITIALIZING',
    'alert': 'Loading...',
    'power': 0,
    'temp': 0,
    'packet_loss': 0,
    'confidence': 0,
    'attack_type': 'None',
    'timestamp': '--:--:--',
    'arp_attack': False,
    'arp_message': 'Scanning...'
}

attack_mode = 'auto'  # 'auto', 'normal', 'fod', 'dos'

def train_charging_detector():
    """Train AI model on normal charging data"""
    print('Training charging anomaly detector...')
    normal_data = []
    for _ in range(500):
        data = generate_normal_session()
        normal_data.append(data)
    
    result = charging_detector.train(normal_data)
    print(f'✓ {result}')
    return True

def get_session_data():
    """Get data based on current attack mode"""
    global attack_mode
    
    if attack_mode == 'normal':
        return generate_normal_session(), 'normal'
    elif attack_mode == 'fod':
        return generate_fod_attack(), 'fod'
    elif attack_mode == 'dos':
        return generate_dos_attack(), 'dos'
    else:  # auto mode
        from data_generator import generate_session
        return generate_session(attack_prob=0.15)

def simulate_charging():
    """Background thread: monitors charging and ARP"""
    global attack_mode
    
    while True:
        if not charging_detector.is_trained:
            time.sleep(1)
            continue
        
        # Check charging data
        session_data, attack_type = get_session_data()
        label, confidence, detected_attack = charging_detector.detect(session_data)
        
        # Check ARP spoofing
        arp_status = arp_detector.get_status()
        
        # Determine overall status (ARP attack takes priority)
        if arp_status['attack_detected']:
            current_status.update({
                'status': 'ANOMALY',
                'alert': '⚠️ ARP SPOOFING DETECTED!',
                'power': session_data['power_draw'],
                'temp': session_data['temp_sensor'],
                'packet_loss': session_data['packet_loss'],
                'confidence': arp_status['confidence'],
                'attack_type': 'ARP Spoofing / MITM',
                'timestamp': time.strftime('%H:%M:%S'),
                'arp_attack': True,
                'arp_message': arp_status['message']
            })
        elif label == 'ANOMALY':
            current_status.update({
                'status': 'ANOMALY',
                'alert': f'⚠️ {detected_attack}!',
                'power': session_data['power_draw'],
                'temp': session_data['temp_sensor'],
                'packet_loss': session_data['packet_loss'],
                'confidence': confidence,
                'attack_type': detected_attack,
                'timestamp': time.strftime('%H:%M:%S'),
                'arp_attack': False,
                'arp_message': 'ARP Clean'
            })
        else:
            current_status.update({
                'status': 'NORMAL',
                'alert': '✓ Safe',
                'power': session_data['power_draw'],
                'temp': session_data['temp_sensor'],
                'packet_loss': session_data['packet_loss'],
                'confidence': confidence,
                'attack_type': 'None',
                'timestamp': time.strftime('%H:%M:%S'),
                'arp_attack': False,
                'arp_message': 'ARP Clean'
            })
        
        time.sleep(2)

@app.route('/')
def index():
    return render_template('dashboard.html')

@app.route('/api/status')
def get_status():
    return jsonify(current_status)

@app.route('/api/set_mode', methods=['POST'])
def set_attack_mode():
    """API endpoint to control attack mode"""
    global attack_mode
    data = request.json
    mode = data.get('mode')
    
    if mode in ['auto', 'normal', 'fod', 'dos']:
        attack_mode = mode
        return jsonify({'success': True, 'mode': mode})
    return jsonify({'success': False}), 400

if __name__ == '__main__':
    print('🔋 Starting EV Security Agent v0.3...')
    print('🛡️ ARP Spoofing Detection enabled')
    
    # Train the charging detector
    train_charging_detector()
    
    # Start simulation thread
    threading.Thread(target=simulate_charging, daemon=True).start()
    
    print('✓ Dashboard running at http://localhost:5000')
    print('✓ Interactive attack control + ARP detection enabled')
    print('Press Ctrl+C to stop')
    app.run(debug=False, port=5000)