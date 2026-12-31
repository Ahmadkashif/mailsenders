# Status

**Done.** Test output: `23 passed in 0.44s` (the suite test is skipped when `data/` has not been fetched: 22 passed, 1 skipped)

Demo: `uv run mailsenders demo`

| Criterion | Evidence |
|---|---|
| 1. Follows the standard | 203 of 203 suite cases, 201 on the first run, against 120 for reading the top record only. `test_full_suite`, `test_results` |
| 2. Names the term that goes over | `test_ten_is_fine_and_eleven_is_not`, `test_the_breaking_term_can_sit_in_another_companys_record`, `test_walk_and_check_count_the_same`, `test_a_loop_ends` |
| 3. Fixes are tested | `test_the_last_fix_lets_everyone_in`, `test_an_include_a_sender_needs_is_never_removed`, `test_no_include_is_removed_without_a_list_of_senders`, `test_missing_include_and_two_records` |
| 4. Exit codes | `test_exit_codes` |
| 5. Reads real DNS answers | `test_raw_answers`, `test_dns_failure_is_not_the_same_as_no_record`, and one live run on example.com |
| 6. Demo offline | `test_demo` |

## Known gaps

- SPF only. DKIM and DMARC are not checked.
- Not compared with pyspf or the free web checkers.
- Fixes were tested on made-up records only. The live DNS client was tried by hand on example.com only.
- After the first run, one checker mistake (letter case in a message) and one mistake in how the suite was read were fixed after seeing the cases. So 203 of 203 is not a score on unseen cases. The first run is.
