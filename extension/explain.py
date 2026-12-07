import numpy as np


def explain_prediction(model, X):
    scaler, classifier = model.steps[0][1], model.steps[1][1]
    if len(classifier.classes_) != 3 or list(X.columns) != list(scaler.feature_names_in_):
        raise ValueError("Expected the original three-class feature layout")
    scaled = scaler.transform(X)
    scores = classifier.decision_function(scaled)
    probabilities = classifier.predict_proba(scaled)
    explanations = []
    for row, values, probability in zip(scaled, scores, probabilities):
        winner = int(np.argmax(values))
        alternatives = values.copy()
        alternatives[winner] = -np.inf
        runner = int(np.argmax(alternatives))
        contributions = (classifier.coef_[winner] - classifier.coef_[runner]) * row
        intercept = float(classifier.intercept_[winner] - classifier.intercept_[runner])
        difference = float(values[winner] - values[runner])
        reconstructed = float(intercept + contributions.sum())
        if not np.isclose(difference, reconstructed, atol=1e-10):
            raise ValueError("Contribution reconstruction failed")
        explanations.append({
            "predicted_class": int(classifier.classes_[winner]),
            "alternative_class": int(classifier.classes_[runner]),
            "model_probability": float(probability[winner]),
            "score_difference": difference, "intercept_difference": intercept,
            "reconstructed_difference": reconstructed,
            "contributions": dict(zip(X.columns, map(float, contributions))),
        })
    return explanations
