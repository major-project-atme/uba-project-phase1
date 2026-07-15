"""
main.py
-------
FastAPI application entry point for the anomaly-detection-service.

Startup sequence:
  1. Load trained model into memory
  2. Load scaler
  3. Initialise SHAP explainer
  4. Start background feature extraction scheduler
  5. Begin serving API requests
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager

from anomaly_detection.api.routes.anomaly import router as anomaly_router
from anomaly_detection.api.routes.model   import router as model_router
from anomaly_detection.model.inference    import load_model_into_memory, is_model_ready
from anomaly_detection.workers.feature_worker import start_scheduler


@asynccontextmanager
async def lifespan(app: FastAPI):
    # ---- STARTUP ----
    print("[main] Starting anomaly-detection-service...")

    # Load model + scaler
    model_loaded = load_model_into_memory()
    if model_loaded:
        print("[main] Model loaded successfully")

        # Initialise SHAP explainer with a small background dataset
        # (If you have training data cached, pass it here for better SHAP quality)
        try:
            import numpy as np
            from anomaly_detection.workers.feature_worker import init_shap_explainer
            from anomaly_detection.model.inference import _model
            from anomaly_detection.config import SEQUENCE_LENGTH, NUM_FEATURES

            # Use random normal-ish values as background if no training data cached
            background = np.random.normal(0.3, 0.1, (50, SEQUENCE_LENGTH, NUM_FEATURES)).astype("float32")
            background = np.clip(background, 0, 1)
            init_shap_explainer(_model, background)
        except Exception as e:
            print(f"[main] SHAP explainer init skipped: {e}")
    else:
        print("[main] WARNING: Model not loaded. "
              "Train first: python -m anomaly_detection.model.trainer")

    # Start the 5-minute feature extraction scheduler
    scheduler = start_scheduler()
    app.state.scheduler = scheduler

    yield

    # ---- SHUTDOWN ----
    if hasattr(app.state, "scheduler"):
        app.state.scheduler.shutdown()
    print("[main] anomaly-detection-service shut down")


app = FastAPI(
    title="UBA — Anomaly Detection Service",
    description="LSTM Autoencoder-based insider threat detection. Scores user sessions and returns risk levels with SHAP explanations.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],   # restrict to dashboard origin in production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register routers
app.include_router(anomaly_router)
app.include_router(model_router)


@app.get("/health")
async def health():
    return {
        "status": "ok",
        "service": "anomaly-detection-service",
        "model_ready": is_model_ready(),
    }
