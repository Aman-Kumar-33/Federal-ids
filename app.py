import os
import torch
import torch.nn as nn
import pandas as pd
import numpy as np
import joblib
from flask import Flask, render_template, request, jsonify
from werkzeug.utils import secure_filename

# --- AI LIBRARIES ---
from captum.attr import IntegratedGradients
from transformers import pipeline

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = 'uploads'
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# ==========================================
# 1. AI ENGINE INITIALIZATION
# ==========================================
print(">>> BOOTING FED-IDS INFERENCE ENGINE...")
device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
print(f"Target Compute Device: {device}")

class LocalIDS_Transformer(nn.Module):
    def __init__(self, input_dim, embed_dim=64, num_heads=4, hidden_dim=128, dropout=0.2):
        super(LocalIDS_Transformer, self).__init__()
        self.input_projection = nn.Linear(input_dim, embed_dim)
        encoder_layer = nn.TransformerEncoderLayer(
            d_model=embed_dim, nhead=num_heads, 
            dim_feedforward=hidden_dim, dropout=dropout, batch_first=True
        )
        self.transformer = nn.TransformerEncoder(encoder_layer, num_layers=2)
        self.classifier = nn.Sequential(
            nn.Linear(embed_dim, 32), nn.ReLU(), nn.Dropout(dropout),
            nn.Linear(32, 1), nn.Sigmoid()
        )
    def forward(self, x):
        embedded = self.input_projection(x)
        embedded_seq = embedded.unsqueeze(1)
        transformer_out = self.transformer(embedded_seq)
        out = transformer_out.squeeze(1)
        return self.classifier(out)

# Load Scaler & PyTorch Model
try:
    scaler = joblib.load('models/scaler.pkl')
    model = LocalIDS_Transformer(input_dim=5).to(device)
    model.load_state_dict(torch.load('models/edge_model.pth', map_location=device))
    model.eval() 
    ig = IntegratedGradients(model) 
    print("[OK] PyTorch Transformer & Scaler Loaded.")
except Exception as e:
    print(f"[ERROR] Could not load model/scaler. Did you run train_and_export.py? Error: {e}")

# Load Offline LLM
print(">>> Loading Local TinyLlama LLM (This may take up to 30 seconds)...")
try:
    llm_pipe = pipeline(
        "text-generation", 
        model="TinyLlama/TinyLlama-1.1B-Chat-v1.0", 
        torch_dtype=torch.bfloat16, 
        device_map="auto"
    )
    print("[OK] TinyLlama Local Engine Online.")
except Exception as e:
    print(f"[WARNING] LLM Engine Offline. System will use fallback text. Error: {e}")
    llm_pipe = None

print(">>> SERVER READY.")
# ==========================================

# --- WEB ROUTING ---
@app.route('/')
def architecture():
    return render_template('index.html')

@app.route('/dashboard')
def dashboard():
    return render_template('dashboard.html')

# --- LIVE INFERENCE API ---
@app.route('/api/analyze', methods=['POST'])
def analyze_telemetry():
    if 'file' not in request.files:
        return jsonify({"error": "No file payload detected"}), 400
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({"error": "Empty filename submitted"}), 400

    if file and file.filename.endswith(('.csv', '.pcap')):
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], secure_filename(file.filename))
        file.save(filepath)
        
        try:
            # 1. READ & PREPARE DATA
            df = pd.read_csv(filepath)
            features_df = df.drop(columns=['Attack_label'], errors='ignore')
            feature_names = features_df.columns.tolist()
            
            X_scaled = scaler.transform(features_df.values)
            tensor_X = torch.tensor(X_scaled, dtype=torch.float32).to(device)
            
            # 2. PYTORCH INFERENCE
            with torch.no_grad():
                outputs = model(tensor_X)
                threat_prob = outputs.mean().item() * 100 
                is_threat = threat_prob > 50.0

            if is_threat:
                # 3. CAPTUM EXPLAINABLE AI (XAI)
                # FIX: ig.attribute returns a single tensor by default, no need to unpack
                attributions = ig.attribute(tensor_X, target=0)
                
                importances = np.mean(np.abs(attributions.cpu().detach().numpy()), axis=0)
                indices = np.argsort(importances)[::-1][:4]
                top_features = [feature_names[i] for i in indices]
                top_scores = [float(importances[i]) for i in indices]
                
                # 4. GENERATIVE REPORTING
                # 4. STRICT GENERATIVE REPORTING (Prompt Engineering)
                # 4. DIRECT GENERATIVE REPORTING (Optimized for 1B Models)
                # 4. RESTRICTIVE GENERATIVE REPORTING (Logical Guardrails)
                if llm_pipe is not None:
                    feat_string = ", ".join([f"{f} (score: {s:.3f})" for f, s in zip(top_features, top_scores)])
                    
                    # We add NEGATIVE CONSTRAINTS to stop the LLM from suggesting "Allow" rules
                    prompt = f"""<|system|>
You are a strict Cybersecurity Firewall Architect. Your ONLY job is to stop attacks. NEVER suggest allowing traffic. You must BLOCK, DROP, or RATE-LIMIT the features being exploited.
<|user|>
An attack is exploiting these specific network features: {feat_string}. 

Write a report with exactly these 3 sections:
1. Attack Name: Name the attack.
2. Threat Mechanism: Explain how the attackers are using the listed features maliciously.
3. Mitigation: Provide 2 strict firewall rules to BLOCK or LIMIT the specific traffic causing the anomaly. Do NOT suggest allowing traffic.
<|assistant|>
"""
                    
                    # Drop temperature even further to force strict adherence to the prompt
                    llm_out = llm_pipe(
                        prompt, 
                        max_new_tokens=400, 
                        temperature=0.2, 
                        top_p=0.85, 
                        repetition_penalty=1.15,
                        do_sample=True
                    )
                    
                    full_text = llm_out[0]["generated_text"]
                    real_llm_text = full_text.split("<|assistant|>")[-1].strip()

                response = {
                    "status": "threat_detected",
                    "threat_probability": float(threat_prob),
                    "top_features": top_features,
                    "feature_scores": top_scores,
                    "llm_alert": real_llm_text
                }

            else:
                # 5. BENIGN STATE
                response = {
                    "status": "safe",
                    "threat_probability": float(threat_prob),
                    "top_features": feature_names[:4],
                    "feature_scores": [0.0] * 4,
                    "llm_alert": "[SYSTEM NORMAL]\nRoutine traffic analysis complete. Local Transformer encoder confirms stable network state."
                }
            
            os.remove(filepath)
            return jsonify(response)
            
        except Exception as e:
            if os.path.exists(filepath): os.remove(filepath)
            return jsonify({"error": f"Inference failure: {str(e)}"}), 500

    return jsonify({"error": "Invalid format. Upload .csv"}), 400

if __name__ == '__main__':
    app.run(debug=True, port=5000)