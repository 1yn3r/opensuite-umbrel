#!/usr/bin/env python3
"""Create a standalone community store using only the Python standard library."""
import argparse
from pathlib import Path
import re
import shutil


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', required=True, help='Public image with an immutable tag or digest')
    parser.add_argument('--repository', required=True, help='HTTPS GitHub URL of your community store')
    parser.add_argument('--output', type=Path, default=Path('dist/umbrel-store'))
    args = parser.parse_args()
    if not re.fullmatch(r'https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', args.repository):
        parser.error('--repository must be https://github.com/OWNER/REPOSITORY (without .git suffix)')
    if args.repository.endswith('.git'):
        parser.error('--repository must not end in .git')
    if not re.fullmatch(r'[a-z0-9][a-z0-9._/:-]*(?:@sha256:[a-f0-9]{64})?', args.image):
        parser.error('--image contains invalid characters')
    if ':' not in args.image.rsplit('/', 1)[-1] or args.image.endswith(':latest'):
        parser.error('--image needs a version tag or sha256 digest, not latest')
    root = Path(__file__).resolve().parents[1]
    output = args.output.resolve()
    if output == root or root.is_relative_to(output):
        parser.error('--output must not be the source directory or its parent')
    if output.exists() and any(output.iterdir()):
        parser.error('--output must be empty; no existing store will be overwritten')
    app = output / 'opensuite-desktop'
    app.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(root / 'umbrel-app-store.yml', output / 'umbrel-app-store.yml')
    shutil.copyfile(root / 'LICENSE', output / 'LICENSE')
    compose = (root / 'opensuite-desktop/docker-compose.yml').read_text(encoding='utf-8')
    compose = re.sub(r'^    # Local build name.*\n', '', compose, flags=re.MULTILINE)
    compose = re.sub(r'^    image: .*$', f'    image: {args.image}', compose, flags=re.MULTILINE)
    (app / 'docker-compose.yml').write_text(compose, encoding='utf-8', newline='\n')
    manifest = (root / 'opensuite-desktop/umbrel-app.yml').read_text(encoding='utf-8')
    for field, value in [('submission', args.repository), ('repo', args.repository),
                         ('support', args.repository + '/issues')]:
        manifest = re.sub(rf'^{field}: .*$', f'{field}: {value}', manifest, flags=re.MULTILINE)
    (app / 'umbrel-app.yml').write_text(manifest, encoding='utf-8', newline='\n')
    (output / 'README.md').write_text(
        '# Open Suite Community App Store\n\n'
        'Unofficial community packaging of Open Web Security Open Suite.\n\n'
        f'Add `{args.repository}` in the Umbrel Community App Store settings.\n\n'
        'Only test systems you own or have explicit authorization to assess. '
        'All users share one desktop. Keep Umbrel authentication enabled.\n\n'
        f'Container image: `{args.image}`.\n', encoding='utf-8', newline='\n')
    print(f'Community store generated at {output}')


if __name__ == '__main__':
    main()