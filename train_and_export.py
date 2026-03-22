# train_and_export.py
import os
import torch
import torch.nn as nn
import torch.optim as optim
import pandas as pd
import numpy as np
from sklearn.preprocessing import StandardScaler
from torch.utils.data import TensorDataset, DataLoader
import joblib

print("--- INITIALIZING FED-IDS TRAINING PROTOCOL ---")

# 1. Create the models directory
os.makedirs('models', exist_ok=True)

# 2. Define the exact Transformer Architecture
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
            nn.Linear(embed_dim, 32),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(32, 1),
            nn.Sigmoid()
        )

    def forward(self, x):
        embedded = self.input_projection(x)
        embedded_seq = embedded.unsqueeze(1)
        transformer_out = self.transformer(embedded_seq)
        out = transformer_out.squeeze(1)
        return self.classifier(out)

# 3. Generate Synthetic Training Data (Matching our 5-feature sample CSV)
print("Generating synthetic telemetry for initial model weighting...")
np.random.seed(42)
num_samples = 5000

# Features: tcp.dstport, tcp.connection.rst, udp.stream, icmp.checksum, http.content_length
X_benign = np.column_stack((
    np.random.choice([80, 443], 2500),          # Normal web ports
    np.zeros(2500),                             # No connection resets
    np.zeros(2500),                             # No weird UDP streams
    np.zeros(2500),                             # Normal ICMP
    np.random.randint(100, 5000, 2500)          # Normal HTTP payloads
))
y_benign = np.zeros(2500)

X_attack = np.column_stack((
    np.random.choice([8080, 22, 4444, 0], 2500), # Anomalous/Scan ports
    np.random.choice([0, 1], 2500, p=[0.2, 0.8]),# High connection resets (SYN Flood)
    np.random.choice([0, 1], 2500, p=[0.7, 0.3]),# Some UDP anomalies
    np.random.choice([0, 65281], 2500),          # Corrupted ICMP
    np.zeros(2500)                               # Often 0 payload in DoS
))
y_attack = np.ones(2500)

X_train = np.vstack((X_benign, X_attack))
y_train = np.concatenate((y_benign, y_attack))

# 4. Fit the Scaler AND SAVE IT (Crucial for live inference!)
scaler = StandardScaler()
X_scaled = scaler.fit_transform(X_train)
joblib.dump(scaler, 'models/scaler.pkl')
print("Saved Data Scaler to models/scaler.pkl")

# 5. Train the Model
device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
model = LocalIDS_Transformer(input_dim=5).to(device) # 5 features!
criterion = nn.BCELoss()
optimizer = optim.Adam(model.parameters(), lr=0.001)

dataset = TensorDataset(torch.tensor(X_scaled, dtype=torch.float32), torch.tensor(y_train, dtype=torch.float32).unsqueeze(1))
loader = DataLoader(dataset, batch_size=64, shuffle=True)

print("Training Transformer Encoder...")
model.train()
for epoch in range(5):
    total_loss = 0
    for batch_X, batch_y in loader:
        batch_X, batch_y = batch_X.to(device), batch_y.to(device)
        optimizer.zero_grad()
        outputs = model(batch_X)
        loss = criterion(outputs, batch_y)
        loss.backward()
        optimizer.step()
        total_loss += loss.item()
    print(f" Epoch {epoch+1}/5 | Loss: {total_loss/len(loader):.4f}")

# 6. Export the weights
torch.save(model.state_dict(), 'models/edge_model.pth')
print("Saved Model Weights to models/edge_model.pth")
print("--- EXPORT COMPLETE ---")