"""Joint classifier scores. The index is not an attack probability."""
def combine(first, second, cutoffs):
    """Map each component's own cutoff to 0.5 before taking the maximum."""
    import numpy as np

    a, b = (np.asarray(x, dtype=float) for x in (first, second))
    if a.shape != b.shape or a.ndim != 1:
        raise ValueError("Unaligned model outputs")
    if len(cutoffs) != 2 or not all(0 < c <= 1 for c in cutoffs):
        raise ValueError("Invalid component cutoff")
    if any(not np.all((x >= 0) & (x <= 1)) for x in (a, b)):
        raise ValueError("Invalid component score")
    return np.maximum(a / (a + cutoffs[0]), b / (b + cutoffs[1]))


class Pair:
    def __init__(self, models, cutoffs):
        if len(models) != 2:
            raise ValueError("Two classifiers are required")
        self.models = models
        self.cutoffs = cutoffs

    def components(self, x):
        import numpy as np
        values = np.asarray(x)
        return [model.predict_proba(values)[:, 1] for model in self.models]

    def scores(self, x):
        return combine(*self.components(x), self.cutoffs)

    def decision(self, vector):
        first, second = self.components([vector])
        value = combine(first, second, self.cutoffs)[0]
        index = int(float(second[0]) / self.cutoffs[1] > float(first[0]) / self.cutoffs[0])
        return float(value), index
