"""Review-only live delta. No subprocesses or live firewall operations."""
from pathlib import Path
import hashlib,re,runpy,sys

def render(snapshot):
    original=re.sub(r'counter packets [0-9]+ bytes [0-9]+','counter',snapshot)
    if hashlib.sha256(original.encode()).hexdigest()!='9956bbad82939ecbb33743b0c3974927c6cff47d79c873f823265b17d22b206e':
        raise ValueError('unexpected perimeter, review again')
    lab=runpy.run_path(str(Path(__file__).with_name('perimeter40.py')))['rules'](True)
    nat=lab.split('table inet fg_perimeter')[0]
    additions=[line for line in lab.splitlines() if 'ct status dnat' in line]
    if len(additions)!=2:raise ValueError('expected two exceptions')
    marker='ct state invalid counter drop\n'
    if original.count(marker)!=1:raise ValueError('invalid chain')
    body=original.replace(marker,marker+'\n'.join(additions)+'\n')
    # New table must not already exist. Both directions are single nft batches.
    reset='delete table inet fg_perimeter\n'
    enable='create table ip fg40_nat\n'+nat+reset+body
    disable='delete table ip fg40_nat\n'+reset+original
    if any(term in enable+disable for term in ['flush ruleset','fg_lab04','fg_d9','masquerade']):
        raise ValueError('out of scope')
    return enable,disable

if __name__=='__main__':
    if sys.argv[1:] not in ([],['--check']):
        raise SystemExit('usage: plan40.py [--check]')
    a=Path('before.txt').read_text()
    enable,disable=render(a)
    assert (enable,disable)==render(Path('after.txt').read_text())
    assert enable.count('ct original ip daddr 192.168.100.200')==2
    assert 'dnat to' not in disable and 'ip daddr 192.168.100.200 counter drop' in disable
    try:render(a.replace('policy drop','policy accept'))
    except ValueError:pass
    else:raise AssertionError('drift')
    files=[(Path(label+'.review'),data.encode()) for label,data in
           [('enable',enable),('rollback',disable)]]
    if sys.argv[1:] or any(p.exists() or p.is_symlink() for p,_ in files):
        for p,data in files:
            if p.is_symlink() or not p.is_file() or p.read_bytes()!=data:
                raise SystemExit(f'D40 missing or changed {p}, no files written')
        print('D40 MATCH enable.review + rollback.review')
        sys.exit(0)
    for p,data in files:
        with p.open('xb') as f:f.write(data)
    print('D40 candidate and rollback generated for review, not applied')
