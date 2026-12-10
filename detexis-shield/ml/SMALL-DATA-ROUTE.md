# Evaluation without more full-day packet downloads

Owner decision, 22 November: remaining multi-gigabyte downloads are impractical.
Do not require the owner to download the rest of CIC's full-day captures. Existing
Monday/CSV/CSIC files and their completed audits remain retained.

The official [CIC-IDS2017 description](https://www.unb.ca/cic/datasets/ids-2017.html)
lists Thursday's capture as 7.8 GB and identifies the web-attack periods. This is
smaller than some reported downloads, but still large; neither the other capture
days nor the entire dataset is needed just to investigate HTTP attacks. No
replacement download or remote packet extraction has yet been validated.

Use the already-audited CSIC request corpus and Monday replay for development
regressions, preserving their provenance/label limitations. Do not invent session
timestamps or treat source anomalies as uniformly malicious. Generated flow CSVs
have joining columns but cannot reconstruct missing HTTP request content.

The authors' [WAF-A-MoLE dataset](https://github.com/zangobot/wafamole_dataset)
provides SQL-query samples in chunks. It is a candidate for focused SQL-pattern
evaluation, **not** a substitute for representative HTTP traffic or a broad web
classifier. Its README says individual chunks are untested and queries may span
newlines, so naive line sampling is invalid. Check license/provenance, record
immutable source hashes and validate record boundaries before acquiring/using it.
No samples from this source have been downloaded, executed, trained on or scored.

## A labeled source for ordinary web requests

Biblio-US17 contains anonymized requests collected at the University of Seville
Library in 2017. Its authors provide daily CLEAN files for the traffic they
classified as normal. Access to the archive requires a copy request, so one
authorized daily CLEAN file would be enough to start the URI-rule comparison.
[Dataset format](https://dtstc.ugr.es/neus-cslab/recursos/ds-biblio/) ·
[Repository access](https://idus.us.es/items/53034f60-d215-44b0-a198-eb8a5229218e/request-a-copy?bitstream=17b2ff3b-90ea-48a4-8ecd-a12edc394361)

From `detexis-shield`, run the offline audit against the authorized extracted
file using the Shield development environment.

```sh
python ml/audit_biblio_clean.py PRIVATE/biblio-2017-02-18.cl
```

The audit reports the source digest, rule fingerprint, evaluated denominator,
exclusions and aggregate matches. Its parser has been exercised with synthetic
records using the documented format. No authorized study file has been
obtained or measured. The source omits precise timestamps, client identity
and user agent. Its requests represent one library's traffic and reflect
the authors' sanitization. A match rate from this cohort is a URI-rule
comparison on that source. Full evaluation still needs independent labels,
modern representative traffic and the additional inputs below.
[Dataset paper](https://link.springer.com/article/10.1186/s42400-024-00336-3)

Independent normal-request evaluation still needs permissioned traffic from real
applications. The current monitor/rule product can be exercised while collecting
that evidence; it must not advertise a calibrated ML classifier meanwhile.
Time/session separation, cross-dataset testing and false-positive confidence
bounds stay required. No threshold or label requirement is relaxed to avoid a
large download. ML remains disabled until those gates actually pass.
