import streamlit as st
import pandas as pd
import numpy as np
import subprocess
import threading  # 👇 NEW: Acts as our background stopwatch
import time       # 👇 NEW: Helps us track the time
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score
from groq import Groq
import joblib
import os
import plotly.graph_objects as go
from live_capture import capture_one_flow

# ---------------- BACKGROUND TASKS ----------------
def auto_unblock(rule_name):
    """Silently deletes the firewall rule in the background."""
    try:
        subprocess.run(f'netsh advfirewall firewall delete rule name="{rule_name}"', shell=True)
    except:
        pass # Ignore errors in the background

# ---------------- PAGE CONFIG ----------------
st.set_page_config(
    page_title="AI-NIDS | Cyber Security Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ---------------- ULTRA PRO CINEMATIC CSS ----------------
st.markdown("""
<style>
.stApp {
    background-color: #000000;
    background-image: 
        linear-gradient(135deg, rgba(0, 5, 15, 0.9) 0%, rgba(0, 30, 70, 0.75) 100%),
        url("https://images.unsplash.com/photo-1550751827-4bd374c3f58b?q=80&w=2070&auto=format&fit=crop");
    background-size: cover, cover;
    background-position: center, 0% 0%;
    background-attachment: fixed, fixed;
    animation: panBackground 60s ease-in-out infinite alternate;
    color: #e0e0e0;
}
@keyframes panBackground {
    0% { background-position: center, 0% 0%; transform: scale(1); }
    100% { background-position: center, 100% 100%; transform: scale(1.05); }
}
.block-container {
    background: rgba(0, 10, 25, 0.4);
    backdrop-filter: blur(12px);
    -webkit-backdrop-filter: blur(12px);
    border: 1px solid rgba(0, 212, 255, 0.2);
    border-radius: 20px;
    padding: 2rem 3rem !important;
    margin-top: 3rem;
    margin-bottom: 3rem;
    box-shadow: 0 15px 35px rgba(0,0,0,0.5), 0 0 20px rgba(0, 212, 255, 0.1);
}
section[data-testid="stSidebar"] {
    background: rgba(0, 5, 12, 0.6) !important;
    backdrop-filter: blur(20px);
    -webkit-backdrop-filter: blur(20px);
    border-right: 1px solid rgba(0, 212, 255, 0.3);
}
h1 { color: #ffffff !important; text-transform: uppercase; letter-spacing: 2px; text-shadow: 0 0 15px rgba(0, 212, 255, 0.8); }
h2, h3, h4 { color: #00d4ff !important; font-weight: 300; }
.stButton>button {
    background: rgba(0, 212, 255, 0.1);
    color: #00d4ff !important;
    border: 1px solid #00d4ff;
    width: 100%;
}
.stButton>button:hover {
    background: #00d4ff;
    color: #000000 !important;
}
.result-card-safe {
    background: linear-gradient(135deg, rgba(0, 255, 170, 0.1), rgba(0, 0, 0, 0.6));
    border-left: 5px solid #00ffaa;
    padding: 25px;
    border-radius: 10px;
}
.result-card-danger {
    background: linear-gradient(135deg, rgba(255, 0, 60, 0.15), rgba(0, 0, 0, 0.6));
    border-left: 5px solid #ff003c;
    padding: 25px;
    border-radius: 10px;
    animation: pulseDanger 2s infinite;
}
@keyframes pulseDanger {
    0% { box-shadow: 0 0 15px rgba(255, 0, 60, 0.2); }
    50% { box-shadow: 0 0 30px rgba(255, 0, 60, 0.6); }
    100% { box-shadow: 0 0 15px rgba(255, 0, 60, 0.2); }
}
</style>
""", unsafe_allow_html=True)

# ---------------- HEADER ----------------
st.markdown("""
<div style='text-align:center; padding-bottom: 30px;'>
    <h1 style='font-size:3.5rem; margin-bottom: 10px;'>🛡️ AI-NIDS Core</h1>
    <p style='color:#00d4ff; font-size:1.2rem; font-family: monospace;'>Advanced Engine for Global Intrusion Surveillance</p>
</div>
""", unsafe_allow_html=True)

# ---------------- FILE CONFIG ----------------
DATA_FILE = "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
MODEL_FILE = "trained_model.pkl"
FEATURE_FILE = "feature_order.pkl"
SCALER_FILE = "scaler.pkl"

# ---------------- SIDEBAR ----------------
st.sidebar.markdown("<h2 style='text-align:center;'>⚙️ UPLINK PROTOCOL</h2>", unsafe_allow_html=True)
groq_api_key = st.sidebar.text_input("🔑 GROQ API KEY", type="password")

@st.cache_data
def load_data(filepath):
    try:
        df = pd.read_csv(filepath)
        df.columns = df.columns.str.strip()
        df.replace([np.inf, -np.inf], np.nan, inplace=True)
        df.dropna(inplace=True)
        if len(df) > 15000:
            df = df.groupby('Label', group_keys=False).apply(lambda x: x.sample(n=min(len(x), 7500)))
        return df
    except Exception as e:
        st.error(f"Error loading data: {e}")
        return None

def train_model(df):
    features = [
        'Flow Duration', 'Total Fwd Packets', 'Total Backward Packets',
        'Total Length of Fwd Packets', 'Fwd Packet Length Max',
        'Flow IAT Mean', 'Flow IAT Std', 'Flow Packets/s'
    ]
    X = df[features]
    y = df['Label']
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.3, random_state=42)
    
    # Random Forest doesn't need scaling! Just fit it directly.
    clf = RandomForestClassifier(n_estimators=120, class_weight="balanced", random_state=42)
    clf.fit(X_train, y_train)
    acc = accuracy_score(y_test, clf.predict(X_test))
    
    joblib.dump(clf, MODEL_FILE)
    joblib.dump(features, FEATURE_FILE)
    return clf, acc, features

def auto_unblock(rule_name):
    """Silently deletes the firewall rule in the background."""
    try:
        subprocess.run(f'netsh advfirewall firewall delete rule name="{rule_name}"', shell=True)
    except:
        pass

df = load_data(DATA_FILE)
if df is not None:
    st.sidebar.success(f"DATASET ONLINE: {len(df)} signatures")
    st.sidebar.dataframe(df['Label'].value_counts())

    if st.sidebar.button("⚡ TRAIN MODEL NOW"):
        with st.spinner("Processing neural weights..."):
            clf, accuracy, feature_names = train_model(df)
            st.session_state['model'] = clf
            st.session_state['features'] = feature_names
            st.sidebar.info(f"CALIBRATION COMPLETE. Precision: {accuracy:.2%}")
            st.rerun()

if os.path.exists(MODEL_FILE) and 'model' not in st.session_state:
    st.session_state['model'] = joblib.load(MODEL_FILE)
    st.session_state['features'] = joblib.load(FEATURE_FILE)


# ---------------- DASHBOARD ----------------
if 'model' in st.session_state:
    col1, _, col2 = st.columns([1.1, 0.1, 1.1])

# -------- Capture Controls & Visualization (LEFT COLUMN) --------
    with col1:
        st.markdown("### 📡 TELEMETRY INTERCEPT")
        st.markdown("<br>", unsafe_allow_html=True)
        
        c1, c2 = st.columns(2)
        with c1:
            if st.button("🎲 RUN SIMULATION"):
                idx = np.random.randint(0, len(df))
                st.session_state['packet'] = df.iloc[idx][st.session_state['features']]
                st.session_state['actual'] = df.iloc[idx]['Label']
                st.rerun() 
        
        with c2:
            if st.button("🔴 LIVE SNIFFER (5s)"):
                # 👇 NEW: Throw away the old data so we start with a clean slate!
                if 'packet' in st.session_state:
                    del st.session_state['packet']
                st.cache_data.clear()
                # 👆 --------------------------------------------------------

                with st.spinner("Monitoring network..."):
                    live_data = capture_one_flow(duration=5)
                    if live_data:
                        for k in ['Flow Duration', 'Flow IAT Mean', 'Flow IAT Std']:
                            if k in live_data: live_data[k] *= 1000000
                        st.session_state['packet'] = pd.Series(live_data)
                        st.session_state['actual'] = "LIVE_TRAFFIC_STREAM"
                        st.rerun()
                    else:
                        st.success("✅ No traffic detected. Network is quiet and safe.")
                        st.rerun() # Force the screen to refresh to clear the Red Alert!

        if 'packet' in st.session_state:
            st.markdown("<br> 🕸️ THREAT SIGNATURE MAP", unsafe_allow_html=True)
            
            # 1. Radar Chart Logic
            feature_order = st.session_state['features']
            packet = st.session_state['packet']
            X_vals = [packet[f] for f in feature_order]
            scaled_X = np.log1p(np.abs(X_vals)) 

            fig = go.Figure(data=go.Scatterpolar(
                r=scaled_X,
                theta=[f.replace(" ", "<br>") for f in feature_order],
                fill='toself', 
                fillcolor='rgba(0, 212, 255, 0.2)',
                line=dict(color='#00d4ff', width=2),
                marker=dict(color='#00ffaa', size=6)
            ))
            
            fig.update_layout(
                polar=dict(
                    bgcolor='rgba(0,0,0,0)', 
                    radialaxis=dict(visible=False),
                    angularaxis=dict(tickfont=dict(color='#00d4ff', size=10))
                ),
                paper_bgcolor='rgba(0,0,0,0)', 
                height=350,
                margin=dict(l=40, r=40, t=30, b=30)
            )
            
            st.plotly_chart(fig, use_container_width=True, key="radar_chart_main")

            # 2. Raw Telemetry Table
            st.markdown("<br> 🔬 RAW TELEMETRY DATA", unsafe_allow_html=True)
            
            packet_df = pd.DataFrame(packet).reset_index()
            packet_df.columns = ["Telemetry Feature", "Captured Value"]
            
            st.table(packet_df)

# -------- Prediction & AI (RIGHT COLUMN) --------
    with col2:
          
         if 'packet' in st.session_state:
            st.markdown("### 👁️ THREAT ANALYSIS")
            X_input = [st.session_state['packet'][f] for f in st.session_state['features']]
            
            # Predict directly from the raw numbers
            prediction = st.session_state['model'].predict([X_input])[0]
            prob = np.max(st.session_state['model'].predict_proba([X_input]))

            # Logic Override
            if st.session_state['packet']['Flow Packets/s'] > 1000 and st.session_state['packet']['Total Length of Fwd Packets'] > 1000000:
                prediction = "Volumetric Flood (High Confidence)"
                prob = 0.99

        # ---------------- FIREWALL OVERRIDE LOGIC ----------------
            # Safely get the Attacker's IP (Defaults to a local IP if not found)
            attacker_ip = st.session_state['packet'].get('Source IP', '192.168.1.50')
            firewall_rule_name = f"AI_NIDS_BLOCK_{attacker_ip}"

            # 1️⃣ Change the auto-lift check to 60 seconds
            if st.session_state.get('firewall_active', False):
                time_blocked = time.time() - st.session_state.get('block_time', 0)
                if time_blocked > 60:  
                    st.session_state['firewall_active'] = False

            # Draw the UI based on Firewall Status
            if st.session_state.get('firewall_active', False):
                # 2️⃣ Change the countdown math to 60
                time_left = int(60 - time_blocked) 
                st.markdown(f'<div class="result-card-safe" style="border-left: 5px solid #00d4ff;"><h2 style="color:#00d4ff;">🛡️ TEMPORARY SHIELD ACTIVE</h2><p>Threat neutralized. Auto-lifting in {time_left} seconds...</p></div>', unsafe_allow_html=True)
                
                if st.button("🔓 LIFT SHIELD EARLY"):
                    try:
                        subprocess.run(f'netsh advfirewall firewall delete rule name="{firewall_rule_name}"', shell=True, check=True)
                        st.session_state['firewall_active'] = False
                        st.rerun()
                    except Exception as e:
                        st.error("⚠️ Could not remove firewall rule. Are you running as Administrator?")

            else:
                if prediction == "BENIGN":
                    st.markdown('<div class="result-card-safe"><h2 style="color:#00ffaa;">✅ STATUS: GREEN</h2><p>No malicious signatures detected.</p></div>', unsafe_allow_html=True)
                else:
                    st.markdown(f'<div class="result-card-danger"><h2 style="color:#ff003c;">🚨 BREACH DETECTED</h2><p>Signature: {prediction}<br>Target IP: {attacker_ip}</p></div>', unsafe_allow_html=True)
                    
                    st.markdown("<br><b>⚠️ DEPLOY COUNTERMEASURES?</b>", unsafe_allow_html=True)
                    col_yes, col_no = st.columns(2)
                    
                    with col_yes:
                        # 3️⃣ Update the button text to say 60s
                        if st.button("⏳ TEMPORARY BLOCK (60s)"): 
                            block_cmd = f'netsh advfirewall firewall add rule name="{firewall_rule_name}" dir=in action=block remoteip={attacker_ip}'
                            try:
                                subprocess.run(block_cmd, shell=True, check=True)
                                
                                st.session_state['firewall_active'] = True
                                st.session_state['block_time'] = time.time()
                                
                                # 4️⃣ Change the hidden background stopwatch to 60.0 seconds!
                                threading.Timer(60.0, auto_unblock, args=[firewall_rule_name]).start() 
                                st.rerun()
                            except Exception as e:
                                st.error("⚠️ Firewall block failed! You must run VS Code as Administrator.")
                                
                    with col_no:
                        if st.button("❌ NO, IGNORE"):
                            pass
                        
            # ---------------- END FIREWALL LOGIC ----------------

            m1, m2 = st.columns(2)
            m1.metric("A.I. CONFIDENCE", f"{prob:.2%}")
            m2.metric("GROUND TRUTH", f"{st.session_state['actual']}")

            st.markdown("---")
            if st.button("DECRYPT THREAT VECTOR"):
                if not groq_api_key:
                    st.error("API Key Required")
                else:
                    try:
                        client = Groq(api_key=groq_api_key)
                        prompt = f"Senior Cyber Engineer: Analyze flow {prediction}. Telemetry: {st.session_state['packet'].to_dict()}. 3-sentence technical brief."
                        completion = client.chat.completions.create(model="llama-3.3-70b-versatile", messages=[{"role": "user", "content": prompt}])
                        st.info(completion.choices[0].message.content)
                    except Exception as e:
                        st.error(f"Groq Error: {e}")
         else:
            st.info("AWAITING INITIALIZATION... Please engage the neural net training from the uplink protocol panel.")