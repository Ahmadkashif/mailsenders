# Data

| Data | Source | Licence | In this repo |
|---|---|---|---|
| RFC 7208 test suite, 203 cases | https://raw.githubusercontent.com/sdgathman/pyspf/master/test/rfc7208-tests.yml | 3-clause BSD style, in `rfc7208-tests.LICENSE` beside it: "Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met" | No. `scripts/fetch.py` gets it and checks its checksum. Only scores are kept here |
| RFC 7208, the SPF standard | https://www.rfc-editor.org/rfc/rfc7208.txt | Read as a reference. No text copied | No |
| `src/mailsenders/data/example.json`, `examples/` | Written for this project. All made up | MIT, like the code | Yes |

Both sources were fetched on 2026-12-31 by plain download. The made-up data uses only names and addresses that are reserved for examples.
