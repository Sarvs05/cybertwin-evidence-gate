# Related-Work Search and Screening Record

## Scope

The review focuses on graph- and cyber-twin-based security analysis that uses connectivity or other evidence to support risk decisions. Its close-candidate question is how studies represent measured or uncertain reachability and how that evidence changes recommendations, including the cost of withholding outputs.

## Scopus records and screening

Two user-supplied Scopus CSV exports were downloaded on 2026-12-22. Each contains 153 rows and they share 124 distinct DOI values. One export includes titles and abstracts; the other contains citation and affiliation metadata. The exact query string, filters, and results-page provenance were not retained.

A second-pass title/abstract screen adjudicated all 153 rows: 7 close candidates, 40 broader-context records, and 106 exclusions. Decisions are recorded in `literature_screening_adjudicated.csv` in the project research directory. These counts describe title/abstract screening, not the number of full texts read.

## Close candidates checked

Six close candidates received full-text review: Joshi et al.; Bánáti and Kail; EviGuard; Al-Araji et al.; Mohammed; and Kövesi et al. For Sammartino and Schneider, publisher-indexed article content was reviewed; a local PDF was not available. The seven comparisons and access notes are recorded in `scopus_close_candidate_review.md`.

The full-text checks found substantial related work on evidence verification and action gating, policy-aware attack graphs, IaC-derived cyber-range graphs, and offline flow-graph risk rankings. The studies differ in task and measurement from the project's repeated active TCP probe aggregation and output-withholding accounting. This is a bounded comparison, not proof of priority.

## Search and citation-chain limits

The original Scopus query and filters are missing, so the search cannot be reproduced exactly. Public citation indexes returned incomplete or inconsistent forward-citation records. The reference lists of the checked papers were examined for relevant leads, but the forward citation chains are not complete. Complete ACM Digital Library and Web of Science searches are not documented here.

This is a targeted related-work review with an explicit search and access boundary.
