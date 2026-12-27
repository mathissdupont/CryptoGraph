"""Paired constructed development controls, not independent accuracy labels."""
from __future__ import annotations

import argparse
import hashlib
import os
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from cryptograph.cpg_loader import load_graph
from cryptograph.cpg_visualizer import write_graph_json
from cryptograph.key_origin import MODEL, analyze_key_origins, audit_claim_structure
from cryptograph.utils import write_json

ROOT = Path(__file__).resolve().parents[1]
PREFIX = 'import os\nfrom Crypto.Cipher import AES\n'
FAMILIES = {
    'literal': 'b"0123456789abcdef"',
    'csprng_api': 'os.urandom(16)',
    'external_configuration': 'os.environ["CONTROL_KEY"].encode("utf-8")',
}
VARIANTS = ('base', 'rename', 'alias', 'identity_wrapper', 'producer_wrapper',
            'unrelated_rng', 'overwrite_after_sink', 'overwrite_before_sink')


def construct(family, variant):
    expression = FAMILIES[family]
    alternate = 'csprng_api' if family == 'literal' else 'literal'
    header = PREFIX
    name = 'material' if variant == 'rename' else 'key'
    body = [f'    {name} = {expression}']
    expected = family
    if variant == 'identity_wrapper':
        header += 'def identity(value):\n    return value\n'
        body += ['    key = identity(key)']
    elif variant == 'producer_wrapper':
        header += f'def produce():\n    return {expression}\n'
        body = ['    key = produce()']
    elif variant == 'alias':
        body += ['    alias = key']
        name = 'alias'
    elif variant == 'unrelated_rng':
        body.insert(0, '    unrelated = os.urandom(16)')
    elif variant == 'overwrite_before_sink':
        body += [f'    key = {FAMILIES[alternate]}']
        expected = alternate
    body += [f'    cipher = AES.new({name}, AES.MODE_ECB)']
    if variant == 'overwrite_after_sink':
        body += [f'    key = {FAMILIES[alternate]}']
    body += ['    return cipher']
    return header + 'def entry():\n' + '\n'.join(body) + '\n', expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    parser.add_argument('--backend', choices=['ast-lite', 'fraunhofer-strict'], default='ast-lite')
    args = parser.parse_args()
    out = args.out_dir.resolve()
    if out.exists():
        parser.error('Use a fresh directory; earlier controls are preserved.')
    out.mkdir(parents=True)
    exporter = Path(os.environ.get('CRYPTOGRAPH_FRAUNHOFER_EXPORTER', ''))
    record = {
        'status': 'started', 'analysis_model': MODEL,
        'generated_at': datetime.now(UTC).isoformat(),
        'scope': 'Constructed development expectations; not independent labels, real-project accuracy, novelty or generalization. Variants share three base families and are not independent samples.',
        'oracle': 'Expected origin fixed by construction before analysis; authored assumptions and generator correctness still require review.',
        'reserved_origin_analysis_executed': False,
        'references_auto_approved': False,
        'exporter_sha256': hashlib.sha256(exporter.read_bytes()).hexdigest() if exporter.is_file() else None,
        'method_sha256': {path.relative_to(ROOT).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
                          for path in [Path(__file__).resolve(), *sorted((ROOT/'src/cryptograph').glob('*.py')),
                              ROOT/'tools/fraunhofer-exporter/src/main/kotlin/io/cryptograph/exporter/Main.kt',
                              ROOT/'tools/fraunhofer-exporter/build.gradle.kts', ROOT/'pyproject.toml']},
        'cases': [],
    }
    write_json(out/'controls.json', record)
    original_log_dir = os.environ.get('CRYPTOGRAPH_EXPORTER_LOG_DIR')
    try:
        for family in FAMILIES:
            for variant in VARIANTS:
                case_id = family + '__' + variant
                folder = out/case_id
                folder.mkdir()
                source = folder/'control.py'
                code, expected = construct(family, variant)
                source.write_text(code, encoding='utf-8', newline='\n')
                case = {'case_id': case_id, 'base_family': family, 'variant': variant,
                        'source_sha256': hashlib.sha256(source.read_bytes()).hexdigest(),
                        'constructed_expected_origins': [expected],
                        'pair_relation': 'origin_changes' if variant == 'overwrite_before_sink' else 'origin_preserved',
                        'conditions': {}}
                graphs = {'source_only': None, 'ast_calls': load_graph(source, 'ast-lite')}
                if args.backend == 'fraunhofer-strict':
                    os.environ['CRYPTOGRAPH_EXPORTER_LOG_DIR'] = str(folder/'exporter-logs')
                    graphs['cpg_calls'] = load_graph(source, 'fraunhofer-strict')
                for condition, graph in graphs.items():
                    if graph is not None:
                        write_graph_json(graph, folder/(condition+'-graph.json'))
                    claims = analyze_key_origins(source, graph)
                    if len(claims) != 1:
                        raise ValueError(f'{case_id}/{condition}: expected exactly one target claim')
                    claim = claims[0]
                    errors = audit_claim_structure(claim, source, graph)
                    if errors:
                        raise ValueError(f'{case_id}/{condition}: {errors}')
                    if claim.status == 'resolved':
                        outcome = 'constructed_agreement' if claim.origins == [expected] and claim.modality == 'must' else 'unexpected_assertion'
                    elif claim.status == 'partial':
                        outcome = 'partial_within_construction' if set(claim.origins) <= {expected} else 'unexpected_assertion'
                    else:
                        outcome = 'abstained'
                    case['conditions'][condition] = {
                        'outcome': outcome, 'claim': claim.model_dump(),
                        'structural_errors': errors,
                    }
                record['cases'].append(case)
                write_json(out/'controls.json', record)
    except Exception as exc:
        record.update(status='failed', failure=f'{type(exc).__name__}: {exc}')
        write_json(out/'controls.json', record)
        raise
    finally:
        if original_log_dir is None:
            os.environ.pop('CRYPTOGRAPH_EXPORTER_LOG_DIR', None)
        else:
            os.environ['CRYPTOGRAPH_EXPORTER_LOG_DIR'] = original_log_dir
    counts = {condition: dict(Counter(case['conditions'][condition]['outcome'] for case in record['cases']))
              for condition in record['cases'][0]['conditions']}
    record.update(status='completed', by_condition=counts, base_family_count=len(FAMILIES))
    write_json(out/'controls.json', record)
    print(counts)
    return 2 if any(count.get('unexpected_assertion', 0) for count in counts.values()) else 0


if __name__ == '__main__':
    raise SystemExit(main())
