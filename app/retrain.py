from app.train import train_and_save

if __name__ == "__main__":
    print("=== PhishGuard Retraining Pipeline ===")
    metrics = train_and_save(version="1.1.0-candidate")
    print("Candidate metrics:", metrics)
    print("Model activated successfully.")
