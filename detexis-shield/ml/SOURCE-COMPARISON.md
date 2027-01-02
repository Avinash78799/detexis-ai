# Offline model comparison

**Release decision** — Both candidates are rejected for live alerts. The beta continues to use rules. The [aggregate results](source-comparison.json) include thresholds and confusion counts.

| Candidate | Flags on CSIC normal | Flags on CSIC anomalous | Flags on CIC benign flows* | Brute force* | XSS* |
| --- | ---: | ---: | ---: | ---: | ---: |
| Logistic regression | 171/24,882 | 743/6,597 | 69/204 | 0/20 | 23/46 |
| XGBoost | 0/24,882 | 1,223/6,597 | 127/204 | 20/20 | 46/46 |

*Each CIC observation is one HTTP request associated with a single candidate flow. Several requests can share a flow. The labels describe flows. The 33.8% and 62.3% flag rates on benign-associated requests show substantial distribution shift. These samples cannot establish per-request accuracy on real sites.*

The experiment pooled the three [CSIC files](CSIC-AUDIT.md) and regrouped all 97,065 rows by a fixed hash of the four SDK features. This is a new diagnostic split. Identical inputs stay together across labels. Counts were 46,705 for fitting, 18,881 for calibration and 31,479 for testing. The existing threshold routine targets a nominal 1% upper bound on normal calibration rows. Repeated observations are dependent, so row-based Wilson bounds in the JSON are descriptive only. CSIC anomalies include invalid benign inputs. The model does not learn definitive malicious labels.

The [four Thursday windows](CIC-DOWNLOAD-AUDIT.md) were held out from fitting and threshold selection. Of 655 HTTP observations, 26 had ambiguous fields and 359 had ambiguous flow associations. Only 270 remained. Do not tune thresholds against this set and reuse it as independent evidence. Production validation requires reviewed request labels, time and session separation, and independent representative traffic. The existing release gates in train.py remain unchanged. No model artifact is written.

## Reproduction

Use the pinned ML environment and the previously audited private files. Windows must match the committed manifest. Supply a trusted local image containing TShark 4.4.19. Run from the Shield directory. Keep the intermediate feature file private.

```powershell
python ml/cic_observations.py $WindowFolder $FlowArchive $TsharkImage $PrivateObservations
python ml/compare_sources.py $CsicFolder $PrivateObservations
```

Compare all input digests against the aggregate report. The source code, hashes and aggregate counts can be shared without sharing the raw traffic.
