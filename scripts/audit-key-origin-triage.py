"""Validate development source-inspection notes; never approve origin labels."""
import argparse
import hashlib
from pathlib import Path

from cryptograph.research_review import validate_review_sources
from cryptograph.utils import load_json


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--triage', type=Path, required=True)
    parser.add_argument('--annotations', type=Path, required=True)
    parser.add_argument('--source-root', type=Path, required=True)
    parser.add_argument('--observations', type=Path, required=True)
    parser.add_argument('--manifest', type=Path, required=True)
    args = parser.parse_args()
    packet = load_json(args.annotations)
    notes = load_json(args.triage)
    try:
        if any(row['split'] != 'development' for row in packet['cases']):
            raise ValueError('This audit refuses reserved/evaluation populations.')
        manifest = load_json(args.manifest)
        if any(project['split'] != 'development' for project in manifest['projects']):
            raise ValueError('This audit refuses reserved/evaluation resources.')
        allowed = {project['id']+'/'+resource['path']: resource['sha256']
                   for project in manifest['projects'] for resource in project['resources']
                   if resource['kind'] == 'source'}
        validate_review_sources(packet, args.source_root)
        if (notes['status'] != 'assistant_source_inspection_not_reference_labels'
            or notes['independent_review'] != 'pending'
            or notes['analysis_model'] != packet['analysis_model']):
            raise ValueError('Triage provenance/model declaration is invalid.')
        observations = load_json(args.observations)
        if (observations['analysis_model'] != packet['analysis_model']
            or hashlib.sha256(args.observations.read_bytes().replace(b'\r\n', b'\n')).hexdigest() != notes['observations_sha256']):
            raise ValueError('Triage observation snapshot/model changed.')
        unresolved = {row['case_id'] for row in observations['conditions']['ast']['cases']
                      if row['conditions']['source_only']['outcome'] == 'abstained'}
        if {row['case_id'] for row in notes['cases']} != unresolved:
            raise ValueError('Triage must preserve the entire unresolved development population.')
        cases = {entry['case_id']: entry for entry in packet['cases']}
        if len({row['case_id'] for row in notes['cases']}) != len(notes['cases']):
            raise ValueError('Duplicate triage identities.')
        for row in notes['cases']:
            original = cases[row['case_id']]
            if row['source_sha256'] != original['source_sha256'] or row['target'] != original['target']:
                raise ValueError('Triage target/source identity changed.')
            if row.get('reviewed_reference') is not None:
                raise ValueError('Triage must not contain approved references.')
            if not row['evidence']:
                raise ValueError('Missing source evidence.')
            for excerpt in row['evidence']:
                if allowed.get(excerpt['source']) != excerpt['source_sha256']:
                    raise ValueError('Evidence is not a pinned manifest source.')
                source = (args.source_root/excerpt['source']).resolve()
                if not source.is_relative_to(args.source_root.resolve()):
                    raise ValueError('Evidence escaped the source root.')
                raw = source.read_bytes()
                if hashlib.sha256(raw).hexdigest() != excerpt['source_sha256']:
                    raise ValueError('Evidence source changed.')
                lines = raw.decode('utf-8-sig').splitlines()
                start, end = excerpt['start_line'], excerpt['end_line']
                if not 1 <= start <= end <= len(lines):
                    raise ValueError('Evidence range is invalid.')
                excerpt_bytes = '\n'.join(lines[start-1:end]).encode('utf-8')
                if hashlib.sha256(excerpt_bytes).hexdigest() != excerpt['excerpt_sha256']:
                    raise ValueError('Evidence excerpt does not match pinned source.')
    except (ValueError, KeyError, OSError, TypeError) as exc:
        parser.exit(3, f'Invalid development triage: {exc}\n')
    print(f"{len(notes['cases'])} development notes and source excerpts verified; no semantic truth or independent labels approved.")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
