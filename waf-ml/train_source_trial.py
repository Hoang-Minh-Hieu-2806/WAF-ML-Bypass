import csv, hashlib, json, random, sys
from collections import Counter
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import joblib
import numpy as np
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_recall_fscore_support
from sklearn.pipeline import Pipeline

sys.path.insert(0, '/workspace/waf-ml')
from build_dataset import row_values
from train_xss_augmented import _load_http_rows, _dedupe, _reservoir_add

ROOT = Path('/workspace')
DATA = ROOT / 'dataset/raw/candidate-sources-20261115/multiclass_baseline_dataset.csv'
XSS = Path('/xss/xss_dataset.csv')
OUT = ROOT / 'temp/candidate-source-trial-20261115'
OUT.mkdir(parents=True, exist_ok=True)
ORDER = ['benign', 'sqli', 'xss']
THRESHOLD = 0.5
CUTOFF = 51
SEED = 20261114
QUOTAS = {'1': 8192, '0': 4096}
EXPECTED_MULTI_SHA = 'd3b3509555924de6e1d37522806f2debd97ea6659e8254a95ad98d19c28a24d6'

def sha256(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()

def key(text):
    return hashlib.sha256(text.strip().lower().encode('utf-8')).digest()

def pipeline():
    return Pipeline([('tfidf', TfidfVectorizer(analyzer='char_wb', ngram_range=(1, 2), sublinear_tf=True, min_df=1)),
                     ('clf', LogisticRegression(max_iter=2000, C=2.0))])

def evaluate(model, rows):
    texts, labels = zip(*rows)
    y = np.asarray(labels)
    pred = model.predict(texts)
    proba = model.predict_proba(texts)
    classes = list(model.classes_)
    attack = proba[:, classes.index('sqli')] + proba[:, classes.index('xss')]
    decision = attack >= THRESHOLD
    truth = y != 'benign'
    p, r, f, support = precision_recall_fscore_support(y, pred, labels=ORDER, zero_division=0)
    binary_cm = confusion_matrix(truth, decision, labels=[False, True]).tolist()
    return {'rows': len(rows), 'class_counts': dict(Counter(labels)),
            'argmax_accuracy': float(accuracy_score(y, pred)),
            'argmax_macro_f1': float(f1_score(y, pred, labels=ORDER, average='macro', zero_division=0)),
            'per_class_argmax': {c: {'precision': float(p[i]), 'recall': float(r[i]), 'f1': float(f[i]), 'support': int(support[i])} for i,c in enumerate(ORDER)},
            'argmax_confusion_labels': ORDER, 'argmax_confusion_matrix': confusion_matrix(y, pred, labels=ORDER).tolist(),
            'p1_attack_decision_threshold': THRESHOLD,
            'p1_binary_confusion_labels': ['benign','malicious'], 'p1_binary_confusion_matrix': binary_cm,
            'p1_binary_accuracy': float(accuracy_score(truth, decision)),
            'p1_binary_f1': float(f1_score(truth, decision, zero_division=0)),
            'p1_false_positive_rate': float(np.mean(decision[y == 'benign'])) if np.any(y == 'benign') else None,
            'p1_false_negative_rate': float(np.mean(~decision[y != 'benign'])) if np.any(y != 'benign') else None}

assert sklearn.__version__ == '1.7.1', sklearn.__version__
actual_hash = sha256(DATA)
assert actual_hash == EXPECTED_MULTI_SHA, actual_hash
assert sha256(XSS) == '81648bab21a3f2859d50fa679fa2b34f54486b920c183460a3efcbbbcc43af4c'

# Rebuild the locked v1.4 fit data so the candidate adds only eligible new rows.
http_train, http_train_keys, http_train_dups = _dedupe(_load_http_rows(ROOT / 'dataset/raw/httpparamsdataset/payload_train.csv'))
http_test, http_test_keys, _ = _dedupe(_load_http_rows(ROOT / 'dataset/raw/httpparamsdataset/payload_test.csv'))
lab_raw = [(text, label) for text, label, _ in row_values()]
lab, lab_keys, lab_dups = _dedupe(lab_raw)
base_train = http_train + [r for r in lab if r[0].strip().lower() not in http_train_keys]
base_train_keys = {key(t) for t,_ in base_train}
lab_key_hashes = {key(t) for t,_ in lab}
http_test_key_hashes = {key(t) for t,_ in http_test}

# All rows from the existing XSS source are excluded from Multi-Class train/test overlap checks.
xss_keys = set()
xss_seen = set()
with XSS.open(encoding='utf-8-sig', newline='') as f:
    for row in csv.DictReader(f):
        text = (row.get('Query') or '').strip()
        if text:
            digest = key(text)
            if digest not in xss_seen:
                xss_seen.add(digest)
                xss_keys.add(digest)
old_source_keys = base_train_keys | http_test_key_hashes | lab_key_hashes | xss_keys

xss_reservoir = {label: [0, []] for label in ('0','1')}
rngs = {label: random.Random(SEED + i) for i,label in enumerate(('0','1'))}
with XSS.open(encoding='utf-8-sig', newline='') as f:
    seen, http_test_norm = set(), {t.strip().lower() for t,_ in http_test}
    for row in csv.DictReader(f):
        label = (row.get('Label') or '').strip(); text = (row.get('Query') or '').strip()
        if label not in ('0','1') or not text: continue
        norm = text.lower()
        if norm in seen: continue
        seen.add(norm)
        if key(text) in base_train_keys or (hashlib.sha256(norm.encode()).digest()[0] >= CUTOFF and norm in http_test_norm): continue
        if hashlib.sha256(norm.encode()).digest()[0] < CUTOFF: continue
        _reservoir_add(xss_reservoir, text, label, QUOTAS, rngs[label])
xss_train = [r for label in ('0','1') for r in xss_reservoir[label][1]]
base_rows, _, base_dups = _dedupe(base_train + xss_train)
assert len(base_rows) == 33118, len(base_rows)
assert {y for _,y in base_rows} == set(ORDER)

# Extract only the values the current WAF actually scores (query values + request payload).
label_map = {'0':'benign','1':'xss','2':'sqli'}
raw_counts, empty_counts = Counter(), Counter()
records = {}
conflicts = set()
duplicate_rows = 0
with DATA.open(encoding='utf-8-sig', newline='') as f:
    for row in csv.DictReader(f):
        raw_label = (row.get('label') or '').strip(); raw_counts[raw_label] += 1
        label = label_map.get(raw_label)
        if label is None: continue
        query_values = [v for _,v in parse_qsl(urlsplit(row.get('url') or '').query, keep_blank_values=True)]
        body = (row.get('payload') or '').strip()
        text = ' '.join([*query_values, *([body] if body else [])]).strip()
        if not text:
            empty_counts[label] += 1
            continue
        digest = key(text)
        if digest in records:
            duplicate_rows += 1
            if records[digest][1] != label: conflicts.add(digest)
        else:
            records[digest] = (text,label)
for digest in conflicts: records.pop(digest, None)

split_train, holdout = [], []
split_conflicts = Counter()
for digest,(text,label) in records.items():
    target = holdout if digest[0] < CUTOFF else split_train
    target.append((text,label,digest))

# Remove any candidate data already represented by the pre-existing public/lab sources.
train_overlap = Counter(); clean_train=[]
for text,label,digest in split_train:
    if digest in old_source_keys: train_overlap[label]+=1
    else: clean_train.append((text,label))
test_overlap = Counter(); clean_test=[]
for text,label,digest in holdout:
    if digest in old_source_keys: test_overlap[label]+=1
    else: clean_test.append((text,label))
assert clean_train and clean_test
assert len({key(t) for t,_ in clean_train} & {key(t) for t,_ in clean_test}) == 0
assert {y for _,y in clean_train} == set(ORDER), Counter(y for _,y in clean_train)
assert {y for _,y in clean_test} == set(ORDER), Counter(y for _,y in clean_test)

baseline = joblib.load(ROOT / 'waf-ml/artifacts/v1.4/model.joblib')
candidate = pipeline().fit([t for t,_ in base_rows + clean_train], [y for _,y in base_rows + clean_train])
joblib.dump(candidate, OUT / 'model.joblib', compress=3)
metrics = {
 'model_version':'source-trial-multiclass-20261115', 'sklearn_version':sklearn.__version__,
 'input_sha256':actual_hash, 'existing_xss_source_sha256':sha256(XSS),
 'protocol':{'feature_extraction':'query values plus payload field, matching current WAF _score_text; no host/path fields','split':'deduplicated payload-level SHA-256 first-byte bucket <51/256 holdout','seed':None,'family_disjoint':False,'threshold':THRESHOLD,'model':'TfidfVectorizer(char_wb,(1,2),sublinear_tf,min_df=1)+LogisticRegression(C=2.0,max_iter=2000)'},
 'source_audit':{'raw_rows_by_label':dict(raw_counts),'empty_unscorable_rows_by_label':dict(empty_counts),'usable_unique_rows_by_label_before_conflict_exclusion':dict(Counter(label for _,label in records.values())),'duplicate_rows_removed':duplicate_rows,'conflicting_payloads_excluded':len(conflicts),'conflicting_payload_sha256':sorted(x.hex() for x in conflicts),'train_rows_before_existing_source_exclusion':len(split_train),'holdout_rows_before_existing_source_exclusion':len(holdout),'train_overlap_excluded_by_label':dict(train_overlap),'holdout_overlap_excluded_by_label':dict(test_overlap),'candidate_train_rows_used':len(clean_train),'candidate_holdout_rows_used':len(clean_test),'fit_base_v1_4_rows_rebuilt':len(base_rows),'base_fit_class_counts':dict(Counter(y for _,y in base_rows))},
 'baseline_v1_4_on_clean_multiclass_holdout':evaluate(baseline,clean_test),
 'combined_candidate_on_same_holdout':evaluate(candidate,clean_test),
 'note':'Exploratory source-level payload test only. It does not prove family-disjoint generalization or WAF-path bypass effectiveness; the source has no family ids. The raw request rows with no query/body value are not scoreable with the current WAF input contract and were excluded.'
}
(OUT/'metrics.json').write_text(json.dumps(metrics,indent=2,ensure_ascii=False),encoding='utf-8')
print(json.dumps(metrics,indent=2,ensure_ascii=False))
