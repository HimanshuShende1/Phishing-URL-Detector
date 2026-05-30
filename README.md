# PhishShield AI: Phishing URL Detection System

A machine learning-based Phishing URL Detection System designed for cybersecurity threat intelligence. It features a Python Flask backend utilizing Pandas, Scikit-learn, and Matplotlib, and a front-end dashboard styled with a high-fidelity cybersecurity theme.

The system evaluates raw URLs in real-time, extracts structural signals (e.g., domain features, URL patterns, presence of keywords), performs predictions using the highest-accuracy classifier (Logistic Regression, Decision Tree, or Random Forest), logs scan history to a persistent CSV database, and visualizes model benchmarks.

---

## Key Features

- **Real-Time Feature Extraction**: Decodes raw URLs into 8 distinctive features: URL length, dots count, hyphens, special characters, HTTPS presence, subdomains depth, direct IP usage, and brand-jacking keywords.
- **Multi-Algorithm Model Comparison**: Trains and benchmark-evaluates three machine learning classifiers:
  1. *Logistic Regression* (interpretable linear classifier)
  2. *Decision Tree* (non-linear boundary model)
  3. *Random Forest* (ensemble classifier for high accuracy)
- **Automatic Model Selection**: Automatically compares evaluation metrics (Accuracy, Precision, Recall, F1-Score) and saves the highest-accuracy champion model to `model.pkl`.
- **Dynamic Threat Visuals**: Generates performance plots via Matplotlib and renders them in the UI dashboard along with model benchmarks.
- **CSV Prediction Logs**: Stores historical scan records locally inside `prediction_history.csv` for audit logging.
- **Interactive UI**: Styled with glassmorphism card panels, threat status gauges, structural feature breakdown charts, and quick preset case buttons.

---

## Technical Stack

- **Backend**: Python 3.x, Flask, Pandas, NumPy, Scikit-learn, Joblib, Matplotlib
- **Frontend**: HTML5, CSS3 (Vanilla), JavaScript (ES6), Lucide Icons
- **Storage**: CSV (Local prediction database)

---

## Repository Structure

```text
phishing-url-detector/
│
├── app.py                     # Flask web server (APIs for prediction, metrics, history)
├── train_model.py             # Machine learning pipeline (data generation, training, metrics, charts)
├── model.pkl                  # Serialized best-performing ML model (generated after training)
├── model_metrics.json         # Evaluation benchmarks for trained models (generated after training)
├── requirements.txt           # Python project package dependencies
│
├── dataset/
│   └── phishing_urls.csv      # Balanced URL training dataset (generated automatically if missing)
│
├── static/
│   ├── css/
│   │   └── style.css          # Cyber-themed styling & animations
│   ├── js/
│   │   └── script.js          # Asynchronous form handling, gauge math, and dynamic metrics
│   └── assets/
│       └── model_comparison.png # Matplotlib benchmarking chart (generated after training)
│
├── templates/
│   └── index.html             # Dashboard homepage HTML template
│
├── utils/
│   └── feature_extraction.py  # Modular URL parser and structural signal extractor
│
└── prediction_history.csv     # Local query history logs (generated automatically on scan)
```

---

## Setup & Local Installation

Follow these steps to run the application locally on your system:

### 1. Clone & Navigate to Project Directory
Open your terminal (PowerShell, Command Prompt, or VS Code integrated terminal) and navigate to the project directory:
```bash
cd "C:\Users\Himanshu\OneDrive\Desktop\Projects\Phishing URL Detector"
```

### 2. Create and Activate Virtual Environment
Create an isolated Python virtual environment to manage dependencies:

**On Windows (Command Prompt / PowerShell):**
```powershell
python -m venv venv
venv\Scripts\activate
```

### 3. Install Dependencies
Install all required libraries specified in `requirements.txt`:
```bash
pip install -r requirements.txt
```

### 4. Train the Machine Learning Models
Run the training pipeline script to generate the synthetic dataset, train the classifiers, benchmark their scores, draw the comparison plot, and serialize the best model:
```bash
python train_model.py
```
*Note: This generates `model.pkl`, `model_metrics.json`, and `static/assets/model_comparison.png`.*

### 5. Launch the Web Application
Start the local development server:
```bash
python app.py
```
Open your browser and navigate to `http://127.0.0.1:5000` to access the application dashboard.

---

## Feature Engineering Signal Details

Our system turns raw URL strings into numerical feature inputs using `utils/feature_extraction.py`:

| Feature Name | Type | Description | Phishing Indicator |
| :--- | :--- | :--- | :--- |
| `url_length` | Integer | Overall character length of the URL | Phishing URLs are often very long to conceal redirects or domains |
| `num_dots` | Integer | Count of dot (`.`) characters | High count indicates deep subdomain spoofing |
| `num_hyphens` | Integer | Count of hyphen (`-`) characters | Frequently used to link fake brand names (e.g. `login-paypal`) |
| `num_special_chars` | Integer | Count of special characters (`@`, `?`, `=`, `&`, `_`, `%`) | Signifies complex URL parameters and redirects |
| `has_https` | Binary (0/1) | Whether the protocol is HTTPS or HTTP | Legitimate services use HTTPS; phishing sites often use HTTP |
| `has_ip` | Binary (0/1) | Whether the domain is a raw IP address (e.g., 192.168.1.1) | Phishers bypass DNS registrations by using raw IP addresses |
| `num_subdomains` | Integer | Count of nested subdomains in host | Multi-layered domain setups are typical for typosquatting |
| `suspicious_words` | Binary (0/1) | Presence of keywords like `login`, `verify`, `secure`, `bank` | Highly correlated with credentials harvesting targets |

---

## GitHub & Render Deployment Instructions

### Deploy to GitHub
1. Create a new repository on GitHub (e.g., `phishing-url-detector`).
2. Do **not** commit the virtual environment folder `venv` or the generated model `model.pkl` to GitHub if you want to keep repository size small, though it's common to commit `model.pkl` for immediate hosting. Add a `.gitignore` file:
   ```text
   venv/
   __pycache__/
   *.pyc
   .DS_Store
   ```
3. Initialize git and push to GitHub:
   ```bash
   git init
   git add .
   git commit -m "Initial commit: ML Phishing URL Detector"
   git branch -M main
   git remote add origin https://github.com/YOUR_USERNAME/phishing-url-detector.git
   git push -u origin main
   ```

### Deploy to Render (Cloud Hosting)
You can deploy this Flask app to Render as a Web Service:

1. **Add Gunicorn to Requirements**: Render needs a production WSGI server. Add `gunicorn` to your `requirements.txt` or install it:
   ```bash
   pip install gunicorn
   ```
2. **Commit changes to GitHub**: Ensure the updated `requirements.txt` is pushed.
3. **Configure Render Web Service**:
   - Go to [Render](https://render.com/) and link your GitHub account.
   - Click **New +** and select **Web Service**.
   - Connect your `phishing-url-detector` repository.
   - Set the following configuration parameters:
     - **Runtime**: `Python`
     - **Build Command**: `pip install -r requirements.txt && python train_model.py` (This builds packages and automatically trains/saves the model on deployment!)
     - **Start Command**: `gunicorn app:app`
     - **Plan**: `Free`
4. **Deploy**: Render will build the site, run the ML training pipeline, generate the chart, and host your real-time detection system on a public URL!
