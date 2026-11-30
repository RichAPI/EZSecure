from flask import Flask, request, jsonify
from flask_cors import CORS
import joblib
import numpy as np
import re
import os
from urllib.parse import urlparse
from network_monitor import monitor_network
from threat_detector import predict_threat
import url_model
from trusted import is_trusted

app = Flask(__name__)
CORS(app)

# Load combined phishing models
rf_phishing = joblib.load('phishing_rf_model.pkl')
ann_phishing = joblib.load('phishing_ann_model.pkl')
scaler_phishing = joblib.load('phishing_scaler.pkl')

# ─── Phishing Scanner ───
PHISHING_THRESHOLD = 0.6


def _valid_url(url):
    """Reject empty or obviously non-URL input instead of guessing."""
    if not url or len(url) > 2000 or ' ' in url.strip():
        return False
    host = urlparse(url if '://' in url else 'http://' + url).hostname or ''
    return '.' in host and len(host) >= 4


# ─── Phishing Scanner ───
@app.route('/scan', methods=['POST'])
def scan_url():
    data = request.get_json(silent=True) or {}
    url = str(data.get('url', '')).strip()

    if not _valid_url(url):
        return jsonify({'error': 'Please enter a full link, for example https://example.com/page'}), 400

    # Well-known sites (docs.google.com, canvas, data.mendeley.com...) skip the model.
    if is_trusted(url):
        return jsonify({
            'url': url,
            'result': 'safe',
            'confidence': 'known site',
            'phishing_probability': 0.0,
            'model': 'trusted-list',
        })

    # Preferred: URL-only model (features computed from the link itself,
    # identical to training). Falls back to the older model if the file is missing.
    if url_model.model_available():
        p = url_model.phishing_probability(url)
        is_phishing = p >= PHISHING_THRESHOLD
        confidence = round((p if is_phishing else 1 - p) * 100, 2)
        return jsonify({
            'url': url,
            'result': 'phishing' if is_phishing else 'safe',
            'confidence': f'{confidence}%',
            'phishing_probability': round(p, 4),
            'model': 'url-v2',
        })
    return scan_url_legacy(url)


def scan_url_legacy(url):
    features = extract_features(url)

    X = np.array([features])
    X_scaled = scaler_phishing.transform(X)

    rf_probs = rf_phishing.predict_proba(X_scaled)
    ann_probs = ann_phishing.predict_proba(X_scaled)
    combined_probs = (rf_probs + ann_probs) / 2

    combined_pred = np.argmax(combined_probs, axis=1)[0]
    classes = rf_phishing.classes_
    prediction = classes[combined_pred]

    confidence = round(float(np.max(combined_probs)) * 100, 2)
    result = 'phishing' if prediction == -1 else 'safe'

    return jsonify({
        'url': url,
        'result': result,
        'confidence': f'{confidence}%',
        'model': 'legacy'
    })

def extract_features(url):
    try:
        parsed = urlparse(url if url.startswith('http') else 'http://' + url)
        domain = parsed.netloc

        having_ip = -1 if re.match(r'\d+\.\d+\.\d+\.\d+', domain) else 1
        url_length = 1 if len(url) < 54 else (0 if len(url) <= 75 else -1)
        shorteners = ['bit.ly','tinyurl','goo.gl','ow.ly','t.co','is.gd']
        shortining = -1 if any(s in domain for s in shorteners) else 1
        at_symbol = -1 if '@' in url else 1
        double_slash = -1 if url.rfind('//') > 7 else 1
        prefix_suffix = -1 if '-' in domain else 1
        dots = domain.count('.')
        sub_domain = 1 if dots == 1 else (0 if dots == 2 else -1)
        ssl = 1 if url.startswith('https') else -1
        domain_reg = -1
        favicon = 1
        port = -1 if re.search(r':\d+', domain) else 1
        https_token = -1 if 'https' in domain.lower() else 1
        request_url = 1
        url_anchor = -1 if any(w in url.lower() for w in ['login','verify','secure','account','update','confirm','bank','paypal']) else 1
        links_tags = 1
        sfh = 1
        submit_email = 1
        suspicious = ['login','verify','secure','account','update','confirm','bank','paypal','ebay','signin']
        abnormal = -1 if any(w in url.lower() for w in suspicious) else 1
        redirect = 1 if url.count('//') <= 1 else -1
        mouseover = 1
        right_click = 1
        popup = 1
        iframe = 1
        age_domain = -1
        dns = 1
        web_traffic = -1 if len(domain) < 5 else 1
        page_rank = -1 if len(domain) < 8 else 1
        google_index = 1
        links_pointing = 1
        stats = -1 if any(w in url.lower() for w in ['login','verify','secure','bank']) else 1

        return [
            having_ip, url_length, shortining, at_symbol, double_slash,
            prefix_suffix, sub_domain, ssl, domain_reg, favicon,
            port, https_token, request_url, url_anchor, links_tags,
            sfh, submit_email, abnormal, redirect, mouseover,
            right_click, popup, iframe, age_domain, dns,
            web_traffic, page_rank, google_index, links_pointing, stats
        ]
    except:
        return [1] * 30

# ─── Wi-Fi Scanner ───
@app.route('/wifi-scan', methods=['GET'])
def wifi_scan():
    try:
        issues = monitor_network()
        if len(issues) == 0:
            status = 'safe'
            message = 'No risky connections detected'
        else:
            status = 'warning'
            message = f'{len(issues)} possible risk(s) found'
        return jsonify({
            'status': status,
            'message': message,
            'issues': issues,
            'total': len(issues)
        })
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e),
            'issues': [],
            'total': 0
        })

# ─── Real file scan (hash lookup) ───
# The phone computes the file's SHA-256 and sends ONLY the hash, never the file.
# We ask VirusTotal whether antivirus engines already know that file.
import json as _json
import urllib.request as _ureq
import urllib.error as _uerr

VT_API_KEY = os.environ.get('VT_API_KEY', '')


def vt_lookup(sha256):
    """Return (status_code, parsed_json_or_None) from VirusTotal for a file hash."""
    req = _ureq.Request(
        'https://www.virustotal.com/api/v3/files/' + sha256,
        headers={'x-apikey': VT_API_KEY, 'accept': 'application/json'})
    try:
        with _ureq.urlopen(req, timeout=15) as r:
            return r.status, _json.loads(r.read().decode('utf-8'))
    except _uerr.HTTPError as e:
        return e.code, None


@app.route('/file-scan', methods=['POST'])
def file_scan():
    data = request.get_json(silent=True) or {}
    sha256 = str(data.get('sha256', '')).strip().lower()
    name = str(data.get('name', ''))[:200]
    if not re.fullmatch(r'[0-9a-f]{64}', sha256):
        return jsonify({'error': 'Bad file fingerprint.'}), 400
    if not VT_API_KEY:
        return jsonify({'error': 'File scanning is not set up on the server yet.'}), 503
    try:
        code, body = vt_lookup(sha256)
    except Exception:
        return jsonify({'error': 'Could not reach the scan service. Try again.'}), 502
    if code == 404:
        return jsonify({
            'status': 'unknown', 'name': name, 'sha256': sha256,
            'message': 'No antivirus engine has seen this exact file before. That is not a guarantee it is safe.',
            'malicious': 0, 'suspicious': 0, 'total': 0})
    if code in (401, 403, 429) or body is None:
        return jsonify({'error': 'The scan service is busy right now. Try again in a minute.'}), 503
    stats = body.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
    mal = int(stats.get('malicious', 0))
    sus = int(stats.get('suspicious', 0))
    total = sum(int(v) for v in stats.values())
    if mal >= 3:
        status, msg = 'malware', f'{mal} of {total} antivirus engines flagged this file as malicious. Do not open it.'
    elif mal + sus >= 1:
        status, msg = 'warning', f'{mal + sus} of {total} antivirus engines flagged this file. Be careful with it.'
    else:
        status, msg = 'safe', f'None of the {total} antivirus engines flagged this file.'
    return jsonify({'status': status, 'name': name, 'sha256': sha256, 'message': msg,
                    'malicious': mal, 'suspicious': sus, 'total': total})


# ─── Malware Scanner (old demo, kept for now) ───
@app.route('/malware-scan', methods=['POST'])
def malware_scan():
    try:
        data = request.json
        cpu = data.get('cpu', 0)
        memory = data.get('memory', 0)
        disk = data.get('disk', 0)
        suspicious_files = data.get('suspicious_files', 0)
        network_anomalies = data.get('network_anomalies', 0)

        rf_percent, ann_percent, combined = predict_threat(
            cpu, memory, disk, suspicious_files, network_anomalies
        )

        if combined > 70:
            status = 'malware'
            message = 'Malware detected on your device!'
        elif combined > 40:
            status = 'warning'
            message = 'Suspicious activity detected'
        else:
            status = 'safe'
            message = 'No malware detected'

        return jsonify({
            'status': status,
            'message': message,
            'rf_score': rf_percent,
            'ann_score': ann_percent,
            'combined_score': combined
        })
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        })

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(debug=False, host='0.0.0.0', port=port)
