import os
import json
import csv
from datetime import datetime
import joblib
import pandas as pd
from flask import Flask, request, jsonify, render_template

from utils.feature_extraction import extract_features

app = Flask(__name__)

# Paths
MODEL_PATH = 'model.pkl'
METRICS_PATH = 'model_metrics.json'
HISTORY_PATH = 'prediction_history.csv'

# Global variables to hold model and metadata
model_data = None

def load_model():
    """
    Loads the trained model from the serialized file.
    """
    global model_data
    if os.path.exists(MODEL_PATH):
        try:
            model_data = joblib.load(MODEL_PATH)
            print(f"Model loaded successfully: {model_data['model_name']} (Accuracy: {model_data['metrics']['accuracy']:.4f})")
            return True
        except Exception as e:
            print(f"Error loading model: {e}")
            return False
    else:
        print("Model file (model.pkl) not found. Please run train_model.py first.")
        return False

# Initialize the model on startup
model_loaded = load_model()

def log_prediction(url, prediction, confidence):
    """
    Logs the prediction to prediction_history.csv.
    """
    file_exists = os.path.exists(HISTORY_PATH)
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    try:
        with open(HISTORY_PATH, mode='a', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            if not file_exists:
                writer.writerow(['timestamp', 'url', 'prediction', 'confidence'])
            # Clean URL to prevent CSV injection or formatting issues, though write row handles commas
            writer.writerow([timestamp, url, prediction, f"{confidence:.2f}%"])
    except Exception as e:
        print(f"Error logging prediction: {e}")

@app.route('/')
def home():
    """
    Renders the dashboard homepage.
    """
    # Check if model exists to show training warning in UI if needed
    model_status = os.path.exists(MODEL_PATH)
    return render_template('index.html', model_trained=model_status)

@app.route('/api/predict', methods=['POST'])
def predict():
    """
    Endpoint to analyze a URL and predict whether it is safe or phishing.
    """
    global model_data, model_loaded
    
    # Reload model if it wasn't loaded successfully before
    if not model_loaded:
        model_loaded = load_model()
        if not model_loaded:
            return jsonify({
                'success': False,
                'error': 'Machine learning model is not trained or loaded. Please run train_model.py first.'
            }), 500
            
    # Get request parameters
    data = request.get_json()
    if not data or 'url' not in data:
        return jsonify({
            'success': False,
            'error': 'Missing URL parameter.'
        }), 400
        
    url = data['url'].strip()
    
    # Simple URL validation
    if not url:
        return jsonify({
            'success': False,
            'error': 'URL cannot be empty.'
        }), 400
        
    # Standard URL character sanity check
    if len(url) < 4 or ' ' in url:
        return jsonify({
            'success': False,
            'error': 'Invalid URL format. Check for spaces or incomplete URL.'
        }), 400
        
    try:
        # 1. Extract features
        features = extract_features(url)
        
        # 2. Convert features to DataFrame with matching columns
        features_df = pd.DataFrame([features])
        
        # Reorder columns to match the feature names used during model training
        expected_features = model_data['feature_names']
        features_df = features_df[expected_features]
        
        # 3. Predict
        model = model_data['model']
        prediction_label = int(model.predict(features_df)[0])
        
        # 4. Get confidence score
        # Note: Logistic Regression, Decision Tree, and Random Forest all support predict_proba
        try:
            probabilities = model.predict_proba(features_df)[0]
            confidence = float(probabilities[prediction_label]) * 100
        except Exception:
            # Fallback if model doesn't support predict_proba
            confidence = 100.0
            
        prediction_text = 'Phishing' if prediction_label == 1 else 'Safe'
        
        # 5. Log prediction in history CSV
        log_prediction(url, prediction_text, confidence)
        
        return jsonify({
            'success': True,
            'data': {
                'url': url,
                'prediction': prediction_text,
                'prediction_label': prediction_label,
                'confidence': round(confidence, 2),
                'features': features,
                'model_name': model_data['model_name'],
                'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }
        })
        
    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({
            'success': False,
            'error': f'An error occurred during feature extraction or model inference: {str(e)}'
        }), 500

@app.route('/api/metrics', methods=['GET'])
def get_metrics():
    """
    Endpoint to retrieve the model performance comparison details.
    """
    if os.path.exists(METRICS_PATH):
        try:
            with open(METRICS_PATH, 'r') as f:
                metrics_data = json.load(f)
            return jsonify({
                'success': True,
                'data': metrics_data
            })
        except Exception as e:
            return jsonify({
                'success': False,
                'error': f'Error reading metrics file: {e}'
            }), 500
    else:
        return jsonify({
            'success': False,
            'error': 'Metrics file not found. Model might not be trained yet.'
        }), 404

@app.route('/api/history', methods=['GET'])
def get_history():
    """
    Endpoint to retrieve prediction history from CSV.
    """
    if not os.path.exists(HISTORY_PATH):
        return jsonify({
            'success': True,
            'data': []
        })
        
    try:
        history = []
        with open(HISTORY_PATH, mode='r', encoding='utf-8') as f:
            reader = csv.DictReader(f)
            for row in reader:
                history.append(row)
                
        # Return history in reverse order (most recent first) up to 50 items
        return jsonify({
            'success': True,
            'data': history[::-1][:50]
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': f'Error reading prediction history: {e}'
        }), 500

if __name__ == '__main__':
    # Start Flask server
    app.run(host='127.0.0.1', port=5000, debug=True)
