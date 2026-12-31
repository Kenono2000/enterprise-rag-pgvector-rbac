with open('README.md', 'r', encoding='utf-8', errors='replace') as f:
    lines = f.readlines()

new_row = (
    "| **Model promotion harness** | `app/rag/model_promotion.py` (`ModelPromotionHarness`) gates "
    "candidate vs. production model promotion with paired bootstrap resampling (default `95%` "
    "confidence, `10,000` resamples, deterministic seed) and blocks promotion on out-of-domain "
    "alignment regression beyond `max_misalignment_regression` (default `0.05`; fail-closed with "
    "`require_alignment_check=True`) via `record_alignment_probe()` / `check_broad_misalignment()` "
    "(arXiv:2612.41736); unit-tested in `tests/test_model_promotion.py`. |"
)

# Find the '## 7. Tech Stack' line and insert before it
insert_idx = None
for i, line in enumerate(lines):
    line_text = line if isinstance(line, str) else str(line)
    if '## 7. Tech Stack' in line_text:
        insert_idx = i
        break

if insert_idx is not None:
    lines.insert(insert_idx, new_row + '\n')
    print(f'Inserted at line {insert_idx+1}')
else:
    lines.append(new_row + '\n')
    print('Appended at end')

with open('README.md', 'w', encoding='utf-8') as f:
    f.writelines(lines)
print('Done')
