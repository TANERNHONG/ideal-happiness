"""Bounded, explicit statistical tests for Pipeline Studio table artifacts.

Sample references name a directly connected block and one column. Study-design
assumptions cannot be established from a table; the analyst must confirm them.
"""
from __future__ import annotations

import json
import math
import re
import warnings

import numpy as np
import pandas as pd
from scipy import stats


KINDS = frozenset({"t_test", "anova", "mann_whitney", "wilcoxon", "kruskal_wallis", "chi_square"})
NAMES = {"t_test": "t-test", "anova": "ANOVA", "mann_whitney": "Mann–Whitney U test",
         "wilcoxon": "Wilcoxon signed-rank test", "kruskal_wallis": "Kruskal–Wallis test", "chi_square": "Chi-square test"}


def configuration(kind, config, parents=None):
    """Validate the execution contract without reading or creating artifacts."""
    if kind not in KINDS:
        raise ValueError("Unknown statistical test.")
    try:
        samples = json.loads(config.get("samples", "[]"))
    except (TypeError, ValueError):
        raise ValueError("Select data columns for this statistical test.") from None
    if not isinstance(samples, list) or len(samples) > 20:
        raise ValueError("Statistical samples must be a list of at most 20 column references.")
    refs = []
    for sample in samples:
        if not isinstance(sample, dict) or set(sample) != {"nodeId", "column"}:
            raise ValueError("Each sample must identify an input block and a column.")
        node_id, column = sample["nodeId"], sample["column"]
        if not isinstance(node_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,120}", node_id) or not isinstance(column, str) or not column.strip() or len(column) > 1000:
            raise ValueError("Each sample needs a valid input block ID and a non-empty column.")
        refs.append((node_id, column))
    if len(set(refs)) != len(refs):
        raise ValueError("Choose distinct data columns; a sample cannot be compared with itself.")
    mode = config.get("chi_mode", "categorical")
    if kind == "chi_square" and mode not in {"categorical", "contingency"}:
        raise ValueError("Choose categorical observations or contingency counts for Chi-square.")
    two = kind in {"t_test", "mann_whitney", "wilcoxon"} or kind == "chi_square" and mode == "categorical"
    minimum = 3 if kind == "anova" else 2
    if two and len(refs) != 2:
        raise ValueError(f"{NAMES[kind]} requires exactly two data columns.")
    if not two and len(refs) < minimum:
        raise ValueError(f"{NAMES[kind]} requires at least {minimum} data columns.")
    if parents is not None and {node_id for node_id, _ in refs} != set(parents):
        raise ValueError("Select columns from each directly connected input; sample references cannot read unconnected blocks.")
    try:
        alpha = float(config.get("alpha", "0.05"))
    except (TypeError, ValueError):
        raise ValueError("Significance level must be between 0 and 1.") from None
    if not math.isfinite(alpha) or not 0 < alpha < 1:
        raise ValueError("Significance level must be between 0 and 1.")
    options = {"missing": ({"reject", "omit"}, "reject"), "design_confirmed": ({"yes", "no"}, "no"),
               "assumption_policy": ({"strict", "warn"}, "strict")}
    if kind in {"t_test", "mann_whitney", "wilcoxon"}:
        options["alternative"] = ({"two-sided", "less", "greater"}, "two-sided")
    if kind == "t_test": options["variant"] = ({"welch", "student", "paired"}, "welch")
    if kind == "anova": options["variant"] = ({"welch", "standard"}, "welch")
    if kind == "chi_square": options["correction"] = ({"yes", "no"}, "no")
    for key, (choices, default) in options.items():
        if config.get(key, default) not in choices:
            raise ValueError(f"Invalid {key.replace('_', ' ')} for {NAMES[kind]}.")
    if config.get("design_confirmed", "no") != "yes":
        raise ValueError("Confirm the study-design assumptions before running this test, including independence and any required row pairing or symmetry.")
    return refs, alpha


def _missing(value):
    return value is None or isinstance(value, str) and not value.strip() or value is pd.NA or value is pd.NaT or isinstance(value, (float, np.floating)) and math.isnan(value)


def _numeric(value, column):
    if isinstance(value, (bool, np.bool_)):
        raise ValueError(f"Column {column!r} contains a boolean; choose numeric measurements or explicit counts.")
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        raise ValueError(f"Column {column!r} contains a non-numeric value.") from None
    if not math.isfinite(number):
        raise ValueError(f"Column {column!r} contains a non-finite value.")
    return number


def _diagnostic(diagnostics, name, status, message, p_value=None):
    item = {"name": name, "status": status, "message": message}
    if p_value is not None: item["p_value"] = float(p_value)
    diagnostics.append(item)


def _normality(values, label, diagnostics):
    if not 3 <= len(values) <= 5000:
        _diagnostic(diagnostics, f"Normality: {label}", "unchecked", "Shapiro–Wilk needs 3–5,000 observations for this check. Review a Q–Q plot and the study design; choose reviewed warnings to proceed.")
    elif np.ptp(values) == 0:
        _diagnostic(diagnostics, f"Normality: {label}", "warning", "All values are identical; normality cannot be assessed.")
    else:
        result = stats.shapiro(values)
        _diagnostic(diagnostics, f"Normality: {label}", "warning" if result.pvalue < .05 else "passed",
                    "Shapiro–Wilk at 0.05: evidence against normality." if result.pvalue < .05 else "Shapiro–Wilk at 0.05: no evidence against normality; this does not establish normality.", result.pvalue)


def _variance(samples, diagnostics):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        result = stats.levene(*samples, center="median")
    if not np.isfinite(result.pvalue):
        _diagnostic(diagnostics, "Equal variances", "unchecked", "Brown–Forsythe Levene check is undefined for these values; use Welch or review this assumption.")
    else:
        _diagnostic(diagnostics, "Equal variances", "warning" if result.pvalue < .05 else "passed",
                    "Brown–Forsythe Levene check at 0.05: evidence of unequal variances; use Welch." if result.pvalue < .05 else "Brown–Forsythe Levene check at 0.05: no evidence of unequal variances; this does not establish equality.", result.pvalue)


def _gate(config, diagnostics):
    problems = [item["message"] for item in diagnostics if item["status"] in {"warning", "unchecked"}]
    if problems and config.get("assumption_policy", "strict") == "strict":
        raise ValueError("Assumption checks need attention before testing: " + " ".join(problems) + " Review the design or select Reviewed warnings to proceed explicitly.")


def execute(kind, config, inputs):
    """Return a single p-value row and an inspectable statistical summary."""
    refs, alpha = configuration(kind, config, inputs)
    diagnostics, raw, dropped = [], [], []
    for node_id, column in refs:
        artifact = inputs[node_id]
        if column not in artifact.columns:
            raise ValueError(f"Input {node_id!r} has no column {column!r}.")
        raw.append([row.get(column) for row in artifact.rows])
    variant = config.get("variant", "welch")
    chi_mode = config.get("chi_mode", "categorical")
    paired = kind == "wilcoxon" or kind == "t_test" and variant == "paired" or kind == "chi_square"
    if paired and len({len(values) for values in raw}) != 1:
        raise ValueError("Paired columns and contingency columns must have the same number of rows; verify row alignment first.")
    if paired:
        mask = [not any(_missing(value) for value in row) for row in zip(*raw)]
        omitted = len(mask) - sum(mask)
        if omitted and kind == "chi_square" and chi_mode == "contingency":
            raise ValueError("Contingency counts cannot be missing; supply every observed count explicitly, including zeros. Count rows cannot be omitted.")
        if omitted and config.get("missing", "reject") == "reject":
            raise ValueError("Missing values found. Select complete-case omission to remove whole aligned rows.")
        cleaned = [[value for value, keep in zip(values, mask) if keep] for values in raw]
        dropped = [omitted] * len(raw)
    else:
        cleaned = [[value for value in values if not _missing(value)] for values in raw]
        dropped = [len(values) - len(clean) for values, clean in zip(raw, cleaned)]
        if any(dropped) and config.get("missing", "reject") == "reject":
            raise ValueError("Missing values found. Select omission to remove missing values independently within each group.")
    labels = [f"{node_id}.{column}" for node_id, column in refs]
    sizes = [len(values) for values in cleaned]
    if any(size < 2 for size in sizes):
        raise ValueError("Each selected column needs at least two usable observations.")
    design_message = "Independent sampling and independent observations within groups are confirmed by the analyst; these cannot be established from the table."
    if kind == "wilcoxon" or kind == "t_test" and variant == "paired":
        design_message = "The analyst confirms correctly aligned row pairs and independent pairs. Wilcoxon additionally needs symmetric differences for a location interpretation; this is not established by a normality test."
    elif kind == "chi_square":
        design_message = "The analyst confirms independent observations, mutually exclusive categories and correct row/category alignment. These cannot be established from the table."
    _diagnostic(diagnostics, "Study design", "confirmed", design_message)
    if any(dropped):
        _diagnostic(diagnostics, "Missing values", "info", f"Omitted values by selected column: {dropped}. " + ("Whole aligned rows were removed." if paired else "Groups were cleaned independently."))
    truncated = any(artifact.meta.get("truncated") for artifact in inputs.values())
    if truncated:
        _diagnostic(diagnostics, "Bounded input", "info", "An upstream source was truncated. This p-value concerns the supplied sample, not the complete dataset.")
    alternative = config.get("alternative", "two-sided")
    extra = {}
    if kind == "chi_square" and chi_mode == "categorical":
        if any(isinstance(value, (dict, list, tuple)) or isinstance(value, (float, np.floating)) and not math.isfinite(value) for values in cleaned for value in values):
            raise ValueError("Categorical columns require finite scalar category labels.")
        # Include the value's type so labels such as integer 1 and text '1' do not silently merge.
        keys = [[(type(value).__name__, str(value)) for value in values] for values in cleaned]
        levels = [list(dict.fromkeys(values)) for values in keys]
        if any(len(values) < 2 for values in levels):
            raise ValueError("Chi-square independence needs at least two observed categories in each column.")
        if len(levels[0]) * len(levels[1]) > 10_000:
            raise ValueError("The categorical contingency table exceeds 10,000 cells; reduce the number of categories.")
        table = np.zeros((len(levels[0]), len(levels[1])), dtype=np.int64)
        index = [{value: i for i, value in enumerate(values)} for values in levels]
        for a, b in zip(*keys): table[index[0][a], index[1][b]] += 1
        extra["categories"] = [[value[1] for value in values] for values in levels]
    else:
        if kind == "chi_square" and len(cleaned) * len(cleaned[0]) > 10_000:
            raise ValueError("The contingency table exceeds 10,000 cells; reduce the number of categories.")
        samples = [np.asarray([_numeric(value, label) for value in values], dtype=float) for label, values in zip(labels, cleaned)]
        if kind == "chi_square":
            table = np.column_stack(samples)
            if np.any(table < 0) or np.any(table != np.floor(table)):
                raise ValueError("Contingency data must contain non-negative integer counts, not measurements, percentages or expected frequencies.")
            if not np.isfinite(table.sum()):
                raise ValueError("Contingency counts are too large.")
    if kind == "chi_square":
        if table.shape[0] < 2 or table.shape[1] < 2 or np.any(table.sum(axis=0) == 0) or np.any(table.sum(axis=1) == 0):
            raise ValueError("The contingency table needs at least two rows and columns and positive row and column totals.")
        expected = stats.contingency.expected_freq(table)
        _diagnostic(diagnostics, "Expected frequencies", "warning" if np.any(expected < 5) else "passed",
                    "Some expected counts are below 5; the chi-square approximation may be unreliable. Use an exact test for sparse counts or review this limitation." if np.any(expected < 5) else "Every expected cell count is at least 5.")
        _gate(config, diagnostics)
        result = stats.chi2_contingency(table, correction=config.get("correction", "no") == "yes")
        method = "Pearson chi-square" + (" with Yates correction for 1 degree of freedom" if config.get("correction", "no") == "yes" else " without continuity correction")
        null = "The two categorical variables are independent."
        extra.update(df=int(result.dof), expected_frequencies=expected.tolist(), observed_frequencies=table.tolist())
    elif kind == "t_test":
        if variant == "paired":
            differences = samples[0] - samples[1]
            if np.var(differences) == 0:
                raise ValueError("Paired differences have zero variance; a t-test has no estimable standard error.")
            _normality(differences, "paired differences", diagnostics)
            _gate(config, diagnostics)
            result, method = stats.ttest_rel(*samples, alternative=alternative), "Paired t-test"
            null = "The mean paired difference is zero."
        else:
            if all(np.var(values) == 0 for values in samples):
                raise ValueError("Both groups have zero variance; a t-test has no estimable standard error.")
            for values, label in zip(samples, labels): _normality(values, label, diagnostics)
            if variant == "student": _variance(samples, diagnostics)
            _gate(config, diagnostics)
            result = stats.ttest_ind(*samples, equal_var=variant == "student", alternative=alternative)
            method = "Student independent t-test" if variant == "student" else "Welch independent t-test"
            null = "The two population means are equal."
        extra["df"] = float(result.df)
    elif kind == "anova":
        if all(np.var(values) == 0 for values in samples) or variant == "welch" and any(np.var(values) == 0 for values in samples):
            raise ValueError("ANOVA needs estimable within-group variance; Welch ANOVA requires non-zero variance in every group.")
        for values, label in zip(samples, labels): _normality(values, label, diagnostics)
        if variant == "standard": _variance(samples, diagnostics)
        _gate(config, diagnostics)
        result = stats.f_oneway(*samples, equal_var=variant == "standard")
        method = "Standard one-way ANOVA" if variant == "standard" else "Welch one-way ANOVA"
        null = "All group population means are equal."
        extra["groups"] = len(samples)
    elif kind == "mann_whitney":
        ties = len(np.unique(np.concatenate(samples))) != sum(sizes)
        # Bound exact dynamic programming; highly unbalanced large inputs use the tie-corrected approximation.
        method_name = "exact" if not ties and min(sizes) <= 8 and max(sizes) <= 50 else "asymptotic"
        if method_name == "asymptotic" and min(sizes) < 10:
            message = "Ties in a small sample make the asymptotic p-value less reliable; consider a permutation analysis or review this limitation." if ties else "The exact calculation was bounded for this unbalanced sample. A group has fewer than ten observations, so review the asymptotic approximation or use a permutation analysis."
            _diagnostic(diagnostics, "Small-sample approximation", "warning", message)
        else:
            _diagnostic(diagnostics, "Rank ties", "info", "Ties are handled by the asymptotic variance correction." if ties else "No tied values; the exact method is used when the bounded sample size permits.")
        _gate(config, diagnostics)
        result = stats.mannwhitneyu(*samples, alternative=alternative, method=method_name)
        method, null = f"Mann–Whitney U ({method_name})", "The two population distributions are equal."
        extra["location_interpretation"] = "A median/location comparison additionally requires comparable distribution shapes; a general distribution difference is not necessarily a median difference."
    elif kind == "wilcoxon":
        differences = samples[0] - samples[1]
        nonzero = differences[differences != 0]
        if not len(nonzero):
            raise ValueError("All paired differences are zero; the Wilcoxon signed-rank test is undefined with zero differences discarded.")
        _diagnostic(diagnostics, "Paired differences", "info", f"Discarded {len(differences) - len(nonzero)} zero differences; absolute-difference ties use SciPy's automatic correction/method. Verify measurement precision so roundoff does not create false ranks.")
        result = stats.wilcoxon(differences, zero_method="wilcox", method="auto", alternative=alternative)
        method, null = "Wilcoxon signed-rank (auto; zero differences discarded)", "The paired-difference distribution is symmetric about zero."
        extra["nonzero_pairs"] = len(nonzero)
    else:
        if len(np.unique(np.concatenate(samples))) < 2:
            raise ValueError("All groups are identical constants; Kruskal–Wallis is undefined.")
        _diagnostic(diagnostics, "Group sizes", "warning" if min(sizes) < 5 else "passed", "The chi-square approximation recommends at least five observations per group." if min(sizes) < 5 else "Every group has at least five observations for the chi-square approximation.")
        _gate(config, diagnostics)
        result = stats.kruskal(*samples)
        method, null = "Kruskal–Wallis H (tie-corrected chi-square approximation)", "The independent groups have the same population distribution."
        extra.update(df=len(samples) - 1, location_interpretation="A median/location comparison requires comparable distribution shapes. Rejection does not identify which groups differ; post-hoc comparisons need multiplicity control.")
    statistic, p_value = float(result.statistic), float(result.pvalue)
    if not math.isfinite(statistic) or not math.isfinite(p_value) or not 0 <= p_value <= 1:
        raise ValueError("The statistical test is undefined for these data; review constant values, sample sizes and assumptions.")
    reject = p_value < alpha
    interpretation = ("Reject the null hypothesis at the chosen significance level." if reject else "Do not reject the null hypothesis; this does not establish equality or absence of an effect.")
    interpretation += " A p-value is the probability of a result at least this extreme under the null model, not the probability that the null hypothesis is true."
    detail = {"name": NAMES[kind], "statistic": statistic, "p_value": p_value, "method": method, "alpha": alpha,
              "alternative": alternative if kind in {"t_test", "mann_whitney", "wilcoxon"} else "omnibus",
              "reject_null": reject, "sample_sizes": sizes, "samples": [{"nodeId": node, "column": column, "rows": size, "omitted": omit} for (node, column), size, omit in zip(refs, sizes, dropped)],
              "diagnostics": diagnostics, "null_hypothesis": null, "interpretation": interpretation, **extra}
    return [{"p_value": p_value}], {"statistical_test": detail, "truncated": truncated}
