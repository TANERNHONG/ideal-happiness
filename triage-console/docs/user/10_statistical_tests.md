# Statistical tests in Pipeline Studio

The block library includes six statistical tests under **Preprocessing & Features**. Each has its own icon and
input requirements. These blocks use SciPy on the local execution service.

## Choose the test

| Block | Question | Selected columns | Study design and assumptions |
|---|---|---|---|
| **t-test** | Do two population means differ? | Exactly two numeric sample columns; one or two input datasets. | Welch and Student variants use independent observations; paired t uses correctly matched observations. Normality concerns each population for independent samples and the differences for pairs. Student also assumes equal variances. |
| **ANOVA** | Does at least one population mean differ? | At least three numeric sample columns, from one or more input datasets. Three columns can come from two datasets. | Independent observations and approximately normal populations. Standard ANOVA also assumes equal variances; Welch ANOVA permits unequal variances. |
| **Mann–Whitney U** | Do two independent distributions differ? | Exactly two numeric or numeric ordinal sample columns, possibly unequal lengths. | Independent samples. No normality assumption. Interpreting a result as a location or median difference requires comparable distribution shapes. |
| **Wilcoxon signed-rank** | Are paired differences distributed symmetrically about zero? | Exactly two numeric columns of equal original length, in verified matched row order. | Independent pairs, meaningful ranked differences, and symmetry of the difference distribution for a location interpretation. No normality requirement. |
| **Kruskal–Wallis** | Do independent groups have the same distribution of ranks? | At least two numeric or numeric ordinal sample columns, possibly unequal lengths. | Independent groups. Similar distribution shapes are needed to interpret differences specifically as median shifts. The chi-square approximation needs adequate group sizes. |
| **Chi-square** | Are two categorical variables associated? | Two categorical columns representing the same observations, or at least two columns of an observed contingency-count table. | Independent observations, mutually exclusive categories, nonnegative integer counts and adequate expected frequencies. |

ANOVA deliberately requires at least three groups in this Studio. SciPy also accepts two, but the Studio's two-group
mean comparison is the t-test. ANOVA and Kruskal–Wallis are omnibus tests: a significant result does not identify
which groups differ. Post-hoc comparisons and multiple-testing corrections are separate analyses.

## Connect datasets and select columns

1. Add one or more source or transformation blocks and connect them to the statistical block's input port.
2. Select the statistical block. For each sample, choose its connected source and column. A source can supply
   several columns; a second source can supply another sample. Every connected source must contribute a column.
3. Choose the test variant, significance level and missing-value policy.
4. Verify the study design described in the settings and confirm it. The software cannot infer independence,
   correct subject matching or measurement meaning from column names.
5. Run a sample, inspect its checks and result, then run the supplied full input when appropriate.

Columns are separate groups; the block does not concatenate every column from every dataset. For example, a t-test
can compare `baseline.reading` with `followup.reading`, or `table.control` with `table.treatment`. In the first case,
choose the paired variant only when rows actually represent the same matched subjects in the same order.

Paired t-tests, Wilcoxon and categorical chi-square align rows by position. They do not join by subject ID. Sort and
verify matching observations beforehand; equal row counts alone do not establish correct pairing.

## Checks before execution

Structural errors always stop the block: incorrect group count, disconnected or duplicate column references,
missing columns, nonnumeric values in numeric tests, infinities, insufficient observations, mismatched paired
lengths, invalid counts or degenerate inputs with no defined test result.

**Reject missing values** is the default. With omission enabled, independent samples drop missing observations
separately. Paired samples remove an entire pair whenever either measurement is missing. Categorical observations
are also omitted as complete rows. Missing contingency-table counts must be supplied explicitly rather than treated
as zero. Counts and omitted observations are reported with the result.

**Strict** assumption checking is the default:

- Parametric tests check normality with Shapiro–Wilk before computing the requested test. Paired t-tests check
  the differences. Shapiro requires at least three observations, and its p-value is not treated as reliable above
  5,000 observations. An unavailable diagnostic is shown explicitly.
- Student's t-test and standard ANOVA check variance homogeneity with median-centred Levene
  (Brown–Forsythe). Welch variants do not require equal variances.
- Kruskal–Wallis checks for at least five observations per group for its asymptotic approximation.
- Chi-square computes the expected contingency counts and checks that each is at least five. Zero row or column
  totals are invalid. Sparse tables need a different analysis, such as Fisher's exact test for a 2 × 2 table.

A failed or unavailable required diagnostic prevents strict execution. **Reviewed warnings** allows an explicitly
reviewed assumption concern to be reported alongside the result; it does not bypass invalid data or an unconfirmed
study design. A passing diagnostic is not proof that an assumption is true. Inspect the data and study design too.
Mann–Whitney and Wilcoxon report rank/tie/zero handling rather than claiming that nonparametric tests have no
assumptions. Automatic method selection avoids unbounded exact calculations on large inputs.

## Outputs and interpretation

The output table contains **one row and one column, `p_value`**. The t-test therefore outputs a single scalar
probability, rather than a row for every original observation. It can connect to a normal Table output block.

The result details retain the test name and method, statistic, group sizes, significance level, null hypothesis,
decision, assumption diagnostics and interpretation. Degrees of freedom and expected frequencies are included
where applicable. Retaining the test's output also retains these details for run history.

The decision compares the p-value with the configured significance level. A small p-value is evidence against the
specified null hypothesis under the test's assumptions. A larger value does not establish equality, equivalence or
absence of association. The p-value is not an effect size, the probability that the null hypothesis is true, or the
probability that an observation is malicious. Repeated testing requires a separate multiple-comparison strategy.

Sample-run results describe only the rows included in that run. Existing Studio source limits and truncation
warnings still apply. A sample p-value is not the p-value of the complete dataset.

## Implementation references

- [Independent t-test and Welch variant](https://docs.scipy.org/doc/scipy/reference/generated/scipy.stats.ttest_ind.html),
  [paired t-test](https://docs.scipy.org/doc/scipy/reference/generated/scipy.stats.ttest_rel.html).
- [One-way and Welch ANOVA](https://docs.scipy.org/doc/scipy/reference/generated/scipy.stats.f_oneway.html).
- [Mann–Whitney U](https://docs.scipy.org/doc/scipy/reference/generated/scipy.stats.mannwhitneyu.html).
- [Wilcoxon signed-rank](https://docs.scipy.org/doc/scipy/reference/generated/scipy.stats.wilcoxon.html).
- [Kruskal–Wallis](https://docs.scipy.org/doc/scipy/reference/generated/scipy.stats.kruskal.html).
- [Chi-square independence](https://docs.scipy.org/doc/scipy/reference/generated/scipy.stats.chi2_contingency.html).
- [Shapiro–Wilk normality](https://docs.scipy.org/doc/scipy/reference/generated/scipy.stats.shapiro.html),
  [Levene variance check](https://docs.scipy.org/doc/scipy/reference/generated/scipy.stats.levene.html).
