from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
import os
import subprocess
import re
from datetime import datetime
from collections import defaultdict

app = Flask(__name__)
app.secret_key = 'smart_wifi_ids_secret_key_2024'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(os.getcwd(), 'instance', 'wifi_scans.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)

# DB Model
class Scan(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    ssid = db.Column(db.String(100), nullable=False)
    bssid = db.Column(db.String(20), nullable=False)
    ssid_bssid_key = db.Column(db.String(125), unique=True, nullable=False)  # "SSID|BSSID"
    signal = db.Column(db.Integer)
    prev_signal = db.Column(db.Integer, default=0)  # for drop detection
    security = db.Column(db.String(20))
    status = db.Column(db.String(20), default='UNKNOWN')
    reason = db.Column(db.String(200))
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    
    __mapper_args__ = {"polymorphic_identity": "scan"}
    
    __table_args__ = (db.UniqueConstraint('ssid_bssid_key'),)

# Default credentials (securely hashed)
DEFAULT_USER = 'admin'
DEFAULT_PASS_HASH = generate_password_hash('admin123')  # Auto-generates secure PBKDF2 hash

def init_db():
    with app.app_context():
        db.create_all()
        # Print the generated hash for reference (remove in production)
        print(f"Generated password hash for admin/admin123: {DEFAULT_PASS_HASH}")

def clean_security(sec):
    """Enhanced WiFi security classification"""
    if not sec:
        return 'Open'
    sec = sec.upper()
    if 'WEP' in sec:
        if '128' in sec:
            return 'WEP 128'
        return 'WEP 64'
    if 'WPA3' in sec:
        if 'SAE' in sec:
            return 'WPA3-SAE'
        return 'WPA3'
    if 'WPA2' in sec:
        if 'PSK' in sec:
            return 'WPA2-PSK'
        return 'WPA2'
    if 'WPA' in sec:
        return 'WPA'
    return 'Open'

def parse_netsh_output(output):
    """Multi-BSSID netsh parser - ALL nearby networks"""
    networks = []
    lines = output.splitlines()
    i = 0
    current_ssid = None
    while i < len(lines):
        line = lines[i].strip()
        # Find SSID
        ssid_match = re.search(r'SSID (\d+) : (.+)', line)
        if ssid_match:
            current_ssid = ssid_match.group(2)
            i += 1
            continue
        
        if current_ssid:
            # BSSID
            b_match = re.search(r'BSSID (\d+) : ([0-9a-fA-F:]{17})', line)
            if b_match:
                bssid_num = b_match.group(1)
                bssid = b_match.group(2)
                # Signal for this BSSID
                signal = None
                security = 'Unknown'
                j = i + 1
                while j < len(lines) and not re.search(r'BSSID \d+ :', lines[j]):
                    s_line = lines[j].strip()
                    s_match = re.search(r'Signal : (\d+)%', s_line)
                    if s_match:
                        signal = int(s_match.group(1))
                    a_match = re.search(r'Authentication : (.+)', s_line)
                    if a_match:
                        security = clean_security(a_match.group(1))
                    e_match = re.search(r'Encryption : (.+)', s_line)
                    if e_match:
                        security = clean_security(e_match.group(1))
                    j += 1
                if signal is not None:
                    networks.append({
                        'ssid': current_ssid,
                        'bssid': bssid,
                        'signal': signal,
                        'security': security
                    })
                i = j - 1  # backtrack
            i += 1
        else:
            i += 1
    return networks

def analyze_and_upsert_networks(networks):
    """Upsert networks with detection logic - unique by ssid_bssid_key"""
    ssid_groups = defaultdict(list)
    for net in networks:
        key = f"{net['ssid']}|{net['bssid']}"
        net['ssid_bssid_key'] = key
        ssid_groups[net['ssid']].append(net)
    
    analyzed = []
    for ssid, nets in ssid_groups.items():
        bssid_count = len(nets)
        if bssid_count > 1:
            # Evil Twin - multiple BSSIDs same SSID
            for net in nets:
                net['status'] = 'EVIL_TWIN'
                net['reason'] = f'Evil Twin: {bssid_count} BSSIDs same SSID "{ssid}"'
                analyzed.append(net)
        else:
            net = nets[0]
            # Single BSSID analysis
            prev = Scan.query.filter_by(ssid_bssid_key=net['ssid_bssid_key']).order_by(Scan.timestamp.desc()).first()
            signal_drop = 0
            if prev and prev.signal:
                signal_drop = prev.signal - net['signal']
            
            status = 'SAFE'
            reasons = []
            if signal_drop > 20:
                status = 'SUSPICIOUS'
                reasons.append(f'Signal DROP {signal_drop}%')
            if net['signal'] < 25:
                status = 'SUSPICIOUS'
                reasons.append(f'Very weak signal {net["signal"]}%')
            if net['signal'] > 95:
                reasons.append('Unusually strong signal')
            weak_sec = ['Open', 'WEP']
            if net['security'] in weak_sec:
                status = 'VULNERABLE'
                reasons.append(f'WEAK security: {net["security"]}')
            
            net['status'] = status
            net['reason'] = '; '.join(reasons) or 'Normal secure network'
            analyzed.append(net)
            # Get previous scan
            prev = Scan.query.filter_by(ssid_bssid_key=net['ssid_bssid_key']).first()
            signal_drop = 0
            if prev and prev.signal > 0:
                signal_drop = prev.signal - net['signal']
            
            status = 'SAFE'
            reasons = []
            if signal_drop > 20:
                status = 'SUSPICIOUS'
                reasons.append(f'Signal drop {signal_drop}p (was {prev.signal}%)')
            if net['signal'] < 30:
                reasons.append('Weak signal <30%')
            if signal_drop < -20:  # sudden increase also suspicious
                reasons.append('Sudden signal spike')
            weak_sec = ['OPEN', 'WEP']
            if any(w in net['security'].upper() for w in weak_sec):
                status = 'VULNERABLE'
                reasons.append(f'Weak/No encryption: {net["security"]}')
            if 'WPA2' in net['security'].upper() or 'WPA3' in net['security'].upper():
                reasons.append('Strong WPA2/WPA3')
            
            net['status'] = status
            net['reason'] = '; '.join(reasons) or 'Stable secure network'
            analyzed.append(net)
    
    # Upsert to DB
    for net in analyzed:
        key = net['ssid_bssid_key']
        existing = Scan.query.filter_by(ssid_bssid_key=key).first()
        if existing:
            # Update
            existing.signal = net['signal']
            existing.prev_signal = existing.signal  # shift for next
            existing.security = net['security']
            existing.status = net['status']
            existing.reason = net['reason']
            existing.timestamp = datetime.utcnow()
            db.session.add(existing)
        else:
            # Create new
            scan = Scan(**net)
            db.session.add(scan)
    db.session.commit()
    
    return analyzed

def get_summary(scans):
    """Dashboard summary - works for Scan objects or dicts"""
    def get_status(item):
        return item.status if hasattr(item, 'status') else item.get('status')
    
    return {
        'total': len(scans),
        'safe': len([s for s in scans if get_status(s) == 'SAFE']),
        'suspicious': len([s for s in scans if get_status(s) == 'SUSPICIOUS']),
        'vulnerable': len([s for s in scans if get_status(s) == 'VULNERABLE']),
        'evil_twin': len([s for s in scans if get_status(s) == 'EVIL_TWIN'])
    }

def get_summary_fresh(networks):
    """Summary for fresh scan dicts"""
    dummy_scans = [{'status': net['status']} for net in networks]
    return get_summary(dummy_scans)

def scan_wifi():
    """Manual scan - called by /api/scan"""
    try:
        print(f"[{datetime.now().strftime('%H:%M:%S')}] Manual WiFi scan STARTED")
        result = subprocess.run(['netsh', 'wlan', 'show', 'networks', 'mode=bssid'], 
                              capture_output=True, text=True, encoding='utf-8', timeout=15)
        networks = parse_netsh_output(result.stdout)
        analyzed = analyze_and_upsert_networks(networks)
        print(f"[{datetime.now().strftime('%H:%M:%S')}] Manual scan COMPLETE: {len(networks)} raw networks → {len(analyzed)} analyzed/upserted")
        return {'success': True, 'networks': analyzed, 'count': len(analyzed)}
    except Exception as e:
        print(f"[{datetime.now().strftime('%H:%M:%S')}] Scan ERROR: {e}")
        return {'success': False, 'error': str(e)} 

# Routes
@app.route('/')
def index():
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    error = None
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()
        print(f"DEBUG - Username len: {len(username)}, repr: {repr(username)}")
        print(f"DEBUG - Password len: {len(password)}, repr: {repr(password)}")
        
        if username == DEFAULT_USER and check_password_hash(DEFAULT_PASS_HASH, password):
            session['logged_in'] = True
            print("LOGIN SUCCESS - Secure hash verified")
            return redirect(url_for('features'))
        else:
            print("LOGIN FAILED - Hash mismatch")
            error = 'Invalid username or password. (admin/admin123)'
    
    return render_template('login.html', error=error)

@app.route('/features')
def features():
    if not session.get('logged_in'):
        return redirect(url_for('login'))
    return render_template('features.html')

@app.route('/dashboard')
def dashboard():
    if not session.get('logged_in'):
        return redirect(url_for('login'))
    # Show ALL unique networks from recent scans
    all_scans = Scan.query.distinct(Scan.ssid_bssid_key).order_by(Scan.timestamp.desc()).limit(100).all()
    summary = get_summary(all_scans)
    return render_template('dashboard.html', scans=all_scans, summary=summary)

@app.route('/api/scan', methods=['POST'])
def api_scan():
    if not session.get('logged_in'):
        return jsonify({'success': False, 'error': 'Not logged in'}), 401
    
    result = scan_wifi()
    
    # Use ONLY this scan's fresh results for response
    if result['success']:
        # Map analyzed dicts to response format (simulate Scan objects for get_summary)
        fresh_scans = []
        for net in result['networks']:
            fresh_scans.append({
                'status': net['status'],
                # add other fields if get_summary needs, but it only uses status
            })
        summary = get_summary_fresh(result['networks'])  # new func below
        
        response_data = {
            'success': True,
            'count': len(result['networks']),
            'summary': summary,
            'scans': [],
            'message': f"Fresh scan complete - {len(result['networks'])} networks analyzed"
        }
        
        # Format analyzed nets for JS
        for net in result['networks']:
            response_data['scans'].append({
                'id': net.get('id', '-'),
                'ssid': net['ssid'],
                'bssid': net['bssid'],
                'signal': net['signal'],
                'security': net['security'],
                'status': net['status'],
                'reason': net['reason'],
                'timestamp': datetime.utcnow().isoformat()
            })
    else:
        response_data = {
            'success': False,
            'count': 0,
            'summary': {'total': 0, 'safe': 0, 'suspicious': 0, 'vulnerable': 0, 'evil_twin': 0},
            'scans': [],
            'error': result.get('error', 'Unknown error')
        }
    
    response = jsonify(response_data)
    response.headers['Content-Type'] = 'application/json'
    return response

@app.route('/history')
def history():
    if not session.get('logged_in'):
        return redirect(url_for('login'))
    scans = Scan.query.order_by(Scan.timestamp.desc()).limit(100).all()
    return render_template('history.html', scans=scans)

@app.route('/logout')
def logout():
    session.pop('logged_in', None)
    return redirect(url_for('login'))

if __name__ == '__main__':
    os.makedirs(os.path.join(os.getcwd(), 'instance'), exist_ok=True)
    init_db()
    app.run(debug=True)
