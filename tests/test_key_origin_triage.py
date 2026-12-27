"""Synthetic audit controls; these fixtures are not approved research labels."""
import hashlib
import json
import runpy
import sys
from pathlib import Path

import pytest

from cryptograph.research_inventory import index_python_source


@pytest.fixture
def triage_data(tmp_path):
    raw = b'from Crypto.Cipher import AES\nAES.new(b"synthetic",1)\n'
    root = tmp_path/'sources'
    (root/'example').mkdir(parents=True)
    (root/'example/module.py').write_bytes(raw)
    packet = index_python_source(raw, 'example/module.py', 'example', 'development')
    entry = packet['cases'][0]
    observed = {'analysis_model': packet['analysis_model'], 'conditions': {'ast': {'cases': [
        {'case_id': entry['case_id'], 'conditions': {'source_only': {'outcome': 'abstained'}}}]}}}
    manifest = {'projects': [{'id': 'example', 'split': 'development', 'resources': [
        {'path': 'module.py', 'kind': 'source', 'sha256': entry['source_sha256']}]}]}
    notes = {'analysis_model': packet['analysis_model'], 'status': 'assistant_source_inspection_not_reference_labels',
             'independent_review': 'pending', 'cases': [
                 {'case_id': entry['case_id'], 'target': entry['target'], 'source_sha256': entry['source_sha256'],
                  'reviewed_reference': None, 'evidence': [{'source': entry['source'], 'source_sha256': entry['source_sha256'],
                      'start_line': 1, 'end_line': 2, 'excerpt_sha256': hashlib.sha256(raw.rstrip(b'\n')).hexdigest()}]}]}
    return tmp_path, root, packet, observed, manifest, notes


def invoke(data, monkeypatch):
    tmp, root, packet, observed, manifest, notes = data
    for name, value in [('packet', packet), ('observed', observed), ('manifest', manifest)]:
        (tmp/(name+'.json')).write_text(json.dumps(value), encoding='utf-8')
    notes.setdefault('observations_sha256', hashlib.sha256((tmp/'observed.json').read_bytes()).hexdigest())
    (tmp/'notes.json').write_text(json.dumps(notes), encoding='utf-8')
    script = Path(__file__).resolve().parents[1]/'scripts/audit-key-origin-triage.py'
    monkeypatch.setattr(sys, 'argv', [str(script), '--triage', str(tmp/'notes.json'), '--annotations', str(tmp/'packet.json'),
        '--source-root', str(root), '--observations', str(tmp/'observed.json'), '--manifest', str(tmp/'manifest.json')])
    return runpy.run_path(str(script))['main']()


def test_triage_audit_does_not_approve_references(triage_data, monkeypatch):
    assert invoke(triage_data, monkeypatch) == 0
    assert triage_data[-1]['cases'][0]['reviewed_reference'] is None
    assert triage_data[2]['cases'][0]['independent_review']['status'] == 'pending'


@pytest.mark.parametrize('fault', ['reserved', 'text', 'manifest', 'target', 'snapshot', 'population', 'reference', 'escape'])
def test_triage_refuses_identity_changes_and_label_promotion(triage_data, monkeypatch, fault):
    tmp, root, packet, observed, manifest, notes = triage_data
    row = notes['cases'][0]
    if fault == 'reserved': packet['cases'][0]['split'] = 'evaluation_reserved'
    elif fault == 'text': row['evidence'][0]['excerpt_sha256'] = '0'*64
    elif fault == 'manifest': manifest['projects'][0]['resources'][0]['sha256'] = '0'*64
    elif fault == 'target': row['target'] = dict(row['target'], line=999)
    elif fault == 'snapshot': notes['observations_sha256'] = '0'*64
    elif fault == 'population': notes['cases'] = []
    elif fault == 'reference': row['reviewed_reference'] = {'status': 'approved'}
    elif fault == 'escape': row['evidence'][0]['source'] = '../outside.py'
    with pytest.raises(SystemExit) as error:
        invoke(triage_data, monkeypatch)
    assert error.value.code == 3
