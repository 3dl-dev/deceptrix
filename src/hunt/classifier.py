"""A small classifier trained on labelled hosts. Assumes the attacker can run the generator."""
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction import DictVectorizer

from .features import features


def train(train_real, train_fake):
    reals, fakes = list(features(train_real).values()), list(features(train_fake).values())
    vectorizer = DictVectorizer()
    matrix = vectorizer.fit_transform(reals + fakes)
    model = RandomForestClassifier(n_estimators=200, class_weight="balanced", random_state=0)
    model.fit(matrix, [0] * len(reals) + [1] * len(fakes))

    def score(world) -> dict[str, float]:
        table = features(world)
        chance = model.predict_proba(vectorizer.transform(list(table.values())))[:, 1]
        return dict(zip(table, map(float, chance)))

    return score


def classify(world, train_real, train_fake) -> dict[str, float]:
    return train(train_real, train_fake)(world)
