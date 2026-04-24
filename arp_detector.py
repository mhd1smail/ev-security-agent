import subprocess
import re
import time
from collections import defaultdict

class ARPSpoofDetector:
    def __init__(self):
        self.baseline_arp = {}
        self.suspicious_macs = defaultdict(int)
        self.attack_detected = False
        self.attack_type = "None"
        self.confidence = 0
        
    def get_arp_table(self):
        """Get current ARP table from system"""
        try:
            if subprocess.os.name == 'nt':  # Windows
                result = subprocess.run(['arp', '-a'], capture_output=True, text=True)
                return self.parse_windows_arp(result.stdout)
            else:  # Linux
                result = subprocess.run(['ip', 'neigh'], capture_output=True, text=True)
                return self.parse_linux_arp(result.stdout)
        except Exception as e:
            print(f"Error getting ARP table: {e}")
            return {}
    
    def parse_windows_arp(self, output):
        """Parse Windows arp -a output"""
        arp_table = {}
        lines = output.split('\n')
        
        for line in lines:
            # Match IP and MAC address
            match = re.search(r'(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})', line)
            if match:
                ip = match.group(1)
                mac = match.group(2).replace('-', ':').lower()
                arp_table[ip] = mac
        
        return arp_table
    
    def parse_linux_arp(self, output):
        """Parse Linux ip neigh output"""
        arp_table = {}
        lines = output.split('\n')
        
        for line in lines:
            parts = line.split()
            if len(parts) >= 3:
                ip = parts[0]
                mac = parts[2].lower() if ':' in parts[2] else None
                if mac and ip:
                    arp_table[ip] = mac
        
        return arp_table
    
    def detect_spoofing(self):
        """Detect ARP spoofing by checking for duplicate MACs"""
        current_arp = self.get_arp_table()
        
        if not current_arp:
            return False, "No ARP data", 0
        
        # Group IPs by MAC address
        mac_to_ips = defaultdict(list)
        for ip, mac in current_arp.items():
            if mac != 'ff:ff:ff:ff:ff:ff':  # Skip broadcast
                mac_to_ips[mac].append(ip)
        
        # Check for duplicate MACs (sign of ARP spoofing)
        suspicious = []
        for mac, ips in mac_to_ips.items():
            if len(ips) > 1:
                suspicious.append((mac, ips))
                self.suspicious_macs[mac] += 1
        
        if suspicious:
            self.attack_detected = True
            self.attack_type = "ARP Spoofing / MITM"
            
            # Calculate confidence based on how many times we've seen this
            max_count = max(self.suspicious_macs.values()) if self.suspicious_macs else 1
            self.confidence = min(85 + (max_count * 2), 99)
            
            return True, f"Duplicate MAC found: {suspicious[0][0]}", self.confidence
        
        self.attack_detected = False
        self.attack_type = "None"
        self.confidence = 0
        return False, "Clean", 0
    
    def get_status(self):
        """Get current detection status"""
        is_attack, message, confidence = self.detect_spoofing()
        
        return {
            'attack_detected': is_attack,
            'attack_type': self.attack_type,
            'confidence': confidence,
            'message': message,
            'arp_entries': len(self.get_arp_table()),
            'suspicious_count': len(self.suspicious_macs)
        }

# Test the detector
if __name__ == '__main__':
    detector = ARPSpoofDetector()
    print("Monitoring ARP table for spoofing attacks...")
    print("Press Ctrl+C to stop\n")
    
    try:
        while True:
            status = detector.get_status()
            alert = "⚠️ ATTACK!" if status['attack_detected'] else "✓ Safe"
            print(f"[{time.strftime('%H:%M:%S')}] {alert} | "
                  f"Type: {status['attack_type']} | "
                  f"Confidence: {status['confidence']}% | "
                  f"ARP Entries: {status['arp_entries']}")
            time.sleep(2)
    except KeyboardInterrupt:
        print("\nStopped.")