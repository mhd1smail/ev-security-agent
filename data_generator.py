import random
import time

def generate_normal_session():
    '''Simulates normal EV charging metrics'''
    return {
        'timestamp': time.time(),
        'power_draw': round(random.uniform(3.0, 7.0), 2),
        'voltage': round(random.uniform(220, 240), 1),
        'current': round(random.uniform(13, 32), 1),
        'temp_sensor': round(random.uniform(25, 45), 1),
        'fod_status': 0,
        'packet_loss': round(random.uniform(0, 2), 1),
        'latency_ms': round(random.uniform(10, 50), 1)
    }

def generate_fod_attack():
    '''Simulates FOD sensor spoofing'''
    data = generate_normal_session()
    data['fod_status'] = 1
    data['temp_sensor'] = round(random.uniform(60, 80), 1)
    data['power_draw'] = round(random.uniform(8, 12), 2)
    return data

def generate_dos_attack():
    '''Simulates WiFi DoS on charging comms'''
    data = generate_normal_session()
    data['packet_loss'] = round(random.uniform(40, 80), 1)
    data['latency_ms'] = round(random.uniform(200, 1000), 1)
    return data

def generate_session(attack_prob=0.1):
    '''Main generator: 90% normal, 10% attack'''
    if random.random() < attack_prob:
        attack_type = random.choice(['fod', 'dos'])
        return generate_fod_attack() if attack_type == 'fod' else generate_dos_attack(), attack_type
    return generate_normal_session(), 'normal'
