import os
import json
import joblib
import pandas as pd
import numpy as np
import matplotlib
# Use Agg backend for matplotlib to prevent GUI popups
matplotlib.use('Agg')
import matplotlib.pyplot as plt

from sklearn.model_selection import train_test_split
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score

from utils.feature_extraction import extract_features

# Paths
DATASET_PATH = 'dataset/phishing_urls.csv'
MODEL_PATH = 'model.pkl'
METRICS_PATH = 'model_metrics.json'
CHARTS_DIR = 'static/assets'
CHART_PATH = os.path.join(CHARTS_DIR, 'model_comparison.png')

def generate_synthetic_dataset(filepath):
    """
    Generates a high-quality, balanced synthetic dataset of safe and phishing URLs 
    and saves it to a CSV file.
    """
    print("Dataset not found. Generating a high-quality synthetic dataset...")
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    
    # 1. Safe URL components
    safe_brands = [
        'google', 'facebook', 'microsoft', 'apple', 'amazon', 'netflix', 'github', 
        'stackoverflow', 'wikipedia', 'reddit', 'linkedin', 'twitter', 'instagram', 
        'zoom', 'spotify', 'dropbox', 'chase', 'bankofamerica', 'wellsfargo', 
        'paypal', 'ebay', 'salesforce', 'slack', 'adobe'
    ]
    tlds = ['.com', '.org', '.net', '.edu', '.gov', '.io', '.co.uk', '.co.in', '.org.uk']
    safe_paths = [
        '', '/', '/index.html', '/about', '/contact', '/help', '/docs', '/search', 
        '/home', '/feed', '/profile', '/settings', '/dashboard', '/pricing', '/blog', 
        '/news', '/download'
    ]
    
    # 2. Phishing URL components
    phishing_brands = [
        'paypal', 'chase', 'bankofamerica', 'wellsfargo', 'apple', 'microsoft', 
        'netflix', 'amazon', 'facebook', 'google', 'instagram', 'linkedin', 
        'metamask', 'steam', 'coinbase', 'binance', 'spotify'
    ]
    phishing_keywords = [
        'login', 'verify', 'secure', 'account', 'bank', 'update', 'signin', 
        'webscr', 'admin', 'verification', 'recover', 'wallet', 'password', 
        'validate', 'billing', 'activity', 'support', 'service', 'free', 'giftcard'
    ]
    phishing_tlds = [
        '.com-login.net', '.auth-verify.org', '.secure-update.com', '.support-portal.info', 
        '.xyz', '.cc', '.tk', '.cn', '.ru', '.info', '.biz', '.top', '.gq', '.cf', '.ml'
    ]
    phishing_paths = [
        '/signin.php', '/login/index.html', '/verify/identity', '/secure/auth', 
        '/webscr/cmd-login', '/admin/config.php', '/recover/reset-password', 
        '/free-coins/claim', '/update/billing', '/account/security', '/checkpoint/login', 
        '/verification.html', '/wallet/import'
    ]

    urls = []
    labels = []
    
    np.random.seed(42)
    
    # Generate Safe URLs (2500)
    for _ in range(2500):
        brand = np.random.choice(safe_brands)
        tld = np.random.choice(tlds)
        domain = brand + tld
        
        # 20% chance of a legitimate subdomain
        if np.random.random() < 0.2:
            sub = np.random.choice(['mail', 'blog', 'support', 'docs', 'status', 'api'])
            domain = sub + '.' + domain
        
        path = np.random.choice(safe_paths)
        
        # 30% chance of safe parameters
        param = ""
        if np.random.random() < 0.3:
            param = f"?q={np.random.randint(100, 10000)}&ref={np.random.choice(['home', 'nav', 'footer'])}"
            
        url = f"https://{domain}{path}{param}"
        urls.append(url)
        labels.append(0)
        
    # Generate Phishing URLs (2500)
    for _ in range(2500):
        pattern = np.random.choice([1, 2, 3, 4])
        
        if pattern == 1:
            # IP address instead of domain
            ip = f"{np.random.randint(1, 255)}.{np.random.randint(0, 255)}.{np.random.randint(0, 255)}.{np.random.randint(1, 255)}"
            path = np.random.choice(phishing_paths)
            url = f"http://{ip}{path}"
            
        elif pattern == 2:
            # Domain typosquatting / combinations
            brand = np.random.choice(phishing_brands)
            kw = np.random.choice(phishing_keywords)
            separator = np.random.choice(['-', '', '.'])
            tld = np.random.choice(phishing_tlds)
            
            if np.random.random() < 0.5:
                domain = f"{brand}{separator}{kw}{tld}"
            else:
                domain = f"{kw}{separator}{brand}{tld}"
                
            path = np.random.choice(phishing_paths)
            url = f"http://{domain}{path}"
            
        elif pattern == 3:
            # Long URL with subdomains and query parameters
            brand = np.random.choice(phishing_brands)
            kw1 = np.random.choice(phishing_keywords)
            kw2 = np.random.choice(phishing_keywords)
            domain = f"secure.{brand}-login-portal.com"
            path = f"/{kw1}/{kw2}-identity-verification"
            params = f"?email={brand}_user@example.com&token={np.random.randint(100000, 999999)}&secure=true&session={np.random.randint(10000000, 99999999)}"
            url = f"http://{domain}{path}{params}"
            
        else:
            # Phishing keywords in cheap TLD domain
            brand = np.random.choice(phishing_brands)
            tld = np.random.choice(['.xyz', '.tk', '.cc', '.info'])
            domain = f"verification-alert-{np.random.randint(100, 999)}{tld}"
            path = f"/{brand}-login/"
            url = f"http://{domain}{path}"
            
        urls.append(url)
        labels.append(1)
        
    df = pd.DataFrame({'url': urls, 'label': labels})
    df.to_csv(filepath, index=False)
    print(f"Generated synthetic dataset with {len(df)} URLs at {filepath}.")

def main():
    # 1. Generate dataset if it doesn't exist
    if not os.path.exists(DATASET_PATH):
        generate_synthetic_dataset(DATASET_PATH)
        
    # 2. Load dataset
    print("Loading dataset...")
    df = pd.read_csv(DATASET_PATH)
    
    # 3. Extract features for all URLs
    print("Extracting features (this might take a few moments)...")
    features_list = []
    for idx, row in df.iterrows():
        features = extract_features(row['url'])
        features_list.append(features)
        
    X = pd.DataFrame(features_list)
    y = df['label']
    
    # 4. Train/Test Split
    print("Splitting dataset into train and test sets (80/20)...")
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    # 5. Define Models
    models = {
        'Logistic Regression': LogisticRegression(max_iter=1000, random_state=42),
        'Decision Tree': DecisionTreeClassifier(random_state=42),
        'Random Forest': RandomForestClassifier(n_estimators=100, random_state=42)
    }
    
    metrics_summary = {}
    trained_models = {}
    
    # 6. Train and Evaluate each model
    print("Training models...")
    for name, model in models.items():
        print(f"  Training {name}...")
        model.fit(X_train, y_train)
        y_pred = model.predict(X_test)
        
        # Calculate metrics
        acc = accuracy_score(y_test, y_pred)
        prec = precision_score(y_test, y_pred)
        rec = recall_score(y_test, y_pred)
        f1 = f1_score(y_test, y_pred)
        
        metrics_summary[name] = {
            'accuracy': float(acc),
            'precision': float(prec),
            'recall': float(rec),
            'f1_score': float(f1)
        }
        
        trained_models[name] = model
        print(f"  {name} - Accuracy: {acc:.4f}, Precision: {prec:.4f}, Recall: {rec:.4f}, F1-score: {f1:.4f}")
        
    # 7. Select the best model (based on accuracy)
    best_model_name = max(metrics_summary, key=lambda k: metrics_summary[k]['accuracy'])
    best_model = trained_models[best_model_name]
    best_metrics = metrics_summary[best_model_name]
    
    print(f"\nBest Model Selected: {best_model_name} with Accuracy: {best_metrics['accuracy']:.4f}")
    
    # 8. Save the best model and features list
    print(f"Saving model to {MODEL_PATH}...")
    model_data = {
        'model': best_model,
        'model_name': best_model_name,
        'feature_names': list(X.columns),
        'metrics': best_metrics
    }
    joblib.dump(model_data, MODEL_PATH)
    
    # 9. Save metrics summary to JSON
    print(f"Saving metrics summary to {METRICS_PATH}...")
    with open(METRICS_PATH, 'w') as f:
        json.dump({
            'best_model': best_model_name,
            'all_models': metrics_summary
        }, f, indent=4)
        
    # 10. Generate and save Comparison Chart
    print(f"Generating comparison chart...")
    os.makedirs(CHARTS_DIR, exist_ok=True)
    
    # Reformat data for plotting
    model_names = list(metrics_summary.keys())
    accuracies = [metrics_summary[m]['accuracy'] * 100 for m in model_names]
    precisions = [metrics_summary[m]['precision'] * 100 for m in model_names]
    recalls = [metrics_summary[m]['recall'] * 100 for m in model_names]
    f1s = [metrics_summary[m]['f1_score'] * 100 for m in model_names]
    
    x = np.arange(len(model_names))
    width = 0.18
    
    # Modern cyber styling for Matplotlib chart
    plt.style.use('dark_background')
    fig, ax = plt.subplots(figsize=(10, 6))
    
    # Gradient colors
    rects1 = ax.bar(x - 1.5*width, accuracies, width, label='Accuracy', color='#06b6d4') # Cyan
    rects2 = ax.bar(x - 0.5*width, precisions, width, label='Precision', color='#10b981') # Emerald
    rects3 = ax.bar(x + 0.5*width, recalls, width, label='Recall', color='#f59e0b')     # Amber
    rects4 = ax.bar(x + 1.5*width, f1s, width, label='F1-Score', color='#ef4444')       # Rose
    
    # Add text for labels, title and custom x-axis tick labels, etc.
    ax.set_ylabel('Score (%)', fontsize=12, color='#e5e7eb')
    ax.set_title('Classifier Performance Comparison', fontsize=15, pad=20, color='#ffffff', fontweight='bold')
    ax.set_xticks(x)
    ax.set_xticklabels(model_names, fontsize=11, color='#e5e7eb')
    ax.set_ylim(0, 110)
    ax.legend(facecolor='#111827', edgecolor='#374151', labelcolor='#e5e7eb')
    ax.grid(True, linestyle='--', alpha=0.15, color='#374151')
    
    # Hide top and right spines
    for spine in ['top', 'right']:
        ax.spines[spine].set_visible(False)
        
    ax.spines['left'].set_color('#374151')
    ax.spines['bottom'].set_color('#374151')
    
    # Label bars with heights
    def autolabel(rects):
        for rect in rects:
            height = rect.get_height()
            ax.annotate(f'{height:.1f}%',
                        xy=(rect.get_x() + rect.get_width() / 2, height),
                        xytext=(0, 3),  # 3 points vertical offset
                        textcoords="offset points",
                        ha='center', va='bottom', fontsize=8, color='#d1d5db')
            
    autolabel(rects1)
    autolabel(rects2)
    autolabel(rects3)
    autolabel(rects4)
    
    fig.tight_layout()
    plt.savefig(CHART_PATH, dpi=300, facecolor='#0a0f1d')
    plt.close()
    
    print(f"Chart saved successfully at {CHART_PATH}.")
    print("Model training pipeline complete!")

if __name__ == '__main__':
    main()
