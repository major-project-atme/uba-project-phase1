"""
lstm_autoencoder.py
-------------------
Defines the LSTM Autoencoder architecture.

Architecture:
  Input  : (batch, T=10, features=21)
  Encoder: LSTM(64) → LSTM(32)
  Decoder: RepeatVector(10) → LSTM(32) → LSTM(64) → TimeDistributed Dense(21)
  Output : (batch, T=10, features=21)  ← reconstructed sequence

Loss: Mean Squared Error between input and reconstruction.
Anomaly score = MSE of a new session sequence against the trained model.
"""

import numpy as np
import tensorflow as tf
from tensorflow import keras
from keras import layers, Model
from anomaly_detection.config import SEQUENCE_LENGTH, NUM_FEATURES


def build_lstm_autoencoder(
    sequence_length: int = SEQUENCE_LENGTH,
    num_features: int = NUM_FEATURES,
) -> keras.Model:
    """
    Builds and returns the LSTM Autoencoder model (uncompiled).

    Args:
        sequence_length: number of hourly sessions per sequence (T=10)
        num_features:    number of features per session (21)

    Returns:
        Keras Model
    """
    inputs = keras.Input(shape=(sequence_length, num_features), name="input_sequence")

    # --- ENCODER ---
    # First LSTM: outputs full sequence (for stacking)
    x = layers.LSTM(64, return_sequences=True, name="encoder_lstm_1")(inputs)
    # Second LSTM: outputs only the final hidden state (compressed representation)
    encoded = layers.LSTM(32, return_sequences=False, name="encoder_lstm_2")(x)

    # --- BRIDGE ---
    # Repeat the encoded vector T times so the decoder can output a sequence
    x = layers.RepeatVector(sequence_length, name="repeat_vector")(encoded)

    # --- DECODER ---
    x = layers.LSTM(32, return_sequences=True, name="decoder_lstm_1")(x)
    x = layers.LSTM(64, return_sequences=True, name="decoder_lstm_2")(x)

    # Final dense layer per timestep to reconstruct the original features
    outputs = layers.TimeDistributed(
        layers.Dense(num_features, activation="linear"),
        name="output_reconstruction"
    )(x)

    model = keras.Model(inputs=inputs, outputs=outputs, name="lstm_autoencoder")
    return model


def compile_model(model: keras.Model, learning_rate: float = 0.001) -> keras.Model:
    model.compile(
        optimizer=keras.optimizers.Adam(learning_rate=learning_rate),
        loss="mse",
        metrics=["mae"],
    )
    return model


def compute_reconstruction_errors(
    model: keras.Model,
    sequences: np.ndarray,
) -> np.ndarray:
    """
    Given an array of sequences shape (n, T, features),
    returns a 1D array of MSE reconstruction errors shape (n,).

    Higher error = more anomalous.
    """
    reconstructed = model.predict(sequences, verbose=0)
    # MSE per sequence: mean over time steps and features
    errors = np.mean(np.square(sequences - reconstructed), axis=(1, 2))
    return errors


def compute_threshold(
    training_errors: np.ndarray,
    k: float = 3.0,
) -> float:
    """
    Calibrates the anomaly threshold from training set reconstruction errors.

    threshold = mean + k * std
      k=2: sensitive (more alerts, more false positives)
      k=3: balanced  (default)
      k=4: conservative (fewer, higher-confidence alerts)

    Returns the threshold value as a float.
    """
    mean = float(np.mean(training_errors))
    std  = float(np.std(training_errors))
    threshold = mean + k * std
    print(f"[threshold] mean={mean:.6f}  std={std:.6f}  k={k}  threshold={threshold:.6f}")
    return threshold
