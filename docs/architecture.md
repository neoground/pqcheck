# Contributor map

The flat package supports source execution, a console script and a zipapp using the same `cli.main` entry point.

| Location | Responsibility |
|---|---|
| pqcheck/targets.py | Normalize endpoints; separate logical identity, SNI, destination and port. |
| pqcheck/algorithms.py | Exact identifiers, aliases, evidence references, classifications and offer selection. |
| pqcheck/capabilities.py | Discover native clients once before scheduling remote work. |
| pqcheck/runner.py | Invoke argument arrays without a shell, bound capture and time, reap children and cancel outstanding processes. |
| pqcheck/probes.py | Construct native commands, extract observed protocol fields and certificate metadata. |
| pqcheck/engine.py | Choose follow-up probes, assess evidence, generate recommendations and apply policy. |
| pqcheck/output.py | Render human/plain views. Narrow displays stack long values. |
| pqcheck/cli.py | Parse options, aggregate optional mail listeners, schedule endpoints and serialize JSON. |
| tests/, examples/, docs/ | Offline diagnostics, native integration cases, report examples, versioned schema and methodology. |
| scripts/build.py, .github/workflows/ci.yml | Generate artifacts and exercise the release workflow. |

An endpoint stays in one worker for the entire probe sequence. Output uses the input index, so completion order cannot reorder the final report. Observations hold wire facts and test names. Assessment derives conclusions afterwards. Keep new algorithm names in the registry and add tests for unknown lookalikes. Add a protocol by defining its target rules, constructing a fixed native argv, parsing its completion evidence and adding loopback and negative tests. Recommendations are evidence predicates in engine.py. Add output modes to the argparse choices and dispatch after report assembly. Update the JSON schema and fixture reports alongside changes to machine-readable fields. Readers should ignore unknown additional keys in schema version 1.

