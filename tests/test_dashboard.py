import hashlib
import json
from pathlib import Path
import sys
import tempfile
import tarfile
import io
import unittest
import zipfile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'dashboard'))
sys.path.insert(0,str(ROOT/'pipeline'))
from build import build
from audit_allowlist import extract_zip, extract_tgz

class Tests(unittest.TestCase):
    def test_demo_determinism_privacy_and_diff(self):
        with tempfile.TemporaryDirectory() as tmp:
            a=Path(tmp)/'a'; b=Path(tmp)/'b'
            build(ROOT/'dashboard/demo/manifest.json',a)
            build(ROOT/'dashboard/demo/manifest.json',b)
            for p in a.iterdir():
                self.assertEqual(p.read_bytes(),(b/p.name).read_bytes())
            html=(a/'index.html').read_text()
            self.assertIn('SYNTHETIC DEMONSTRATION',html)
            self.assertIn('Newly observed: demo-marker-b (heuristic); no longer observed: demo-marker-a (static_indicator)',html)
            self.assertIn('Static coverage incomplete',html)
            self.assertIn('Runtime behavior is untested',html)
            self.assertNotIn('PRIVATE_',html)
            self.assertEqual(set(p.name for p in a.iterdir()),{'index.html','style.css','filter.js','methodology.html'})
    def test_retrospective_scan_orders_by_verified_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp)
            import shutil
            shutil.copytree(ROOT/'dashboard/demo',base/'demo')
            p=base/'demo/manifest.json'
            m=json.loads(p.read_text())
            m['reports']=m['reports'][:2]
            m['reports'][0]['scanned_at']='2026-04-01T00:00:00Z'
            for row in m['reports']:
                row['released_at']='2026-01-01T00:00:00Z' if row['version']=='1.0.0' else '2026-02-01T00:00:00Z'
                row['release_source_url']='https://example.com/metadata'
            p.write_text(json.dumps(m))
            build(p,base/'out')
            html=(base/'out/index.html').read_text()
            self.assertIn('Latest recorded release: <strong>1.1.0</strong>',html)
            self.assertIn('Newly observed: demo-marker-b (heuristic); no longer observed: demo-marker-a (static_indicator)',html)

    def test_fail_closed_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp)
            z=base/'x.zip'
            with zipfile.ZipFile(z,'w') as f:
                f.writestr('../forbidden','no')
            with self.assertRaises(ValueError): extract_zip(z,base/'out')
            self.assertFalse((base/'forbidden').exists())
    def test_asset_urls_follow_exact_content_bytes(self):
        import shutil
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            assets=root/'assets'
            shutil.copytree(ROOT/'dashboard/assets',assets)
            manifest=ROOT/'dashboard/demo/manifest.json'
            with patch('build.BASE',root):
                build(manifest,root/'first')
                first=(root/'first/index.html').read_text()
                style=hashlib.sha256((assets/'style.css').read_bytes()).hexdigest()
                script=hashlib.sha256((assets/'filter.js').read_bytes()).hexdigest()
                self.assertIn(f'href="style.css?v={style}"',first)
                self.assertIn(f'src="filter.js?v={script}"',first)
                with (assets/'style.css').open('ab') as f:
                    f.write(b'\n/* cache witness */\n')
                build(manifest,root/'second')
                second=(root/'second/index.html').read_text()
                changed=hashlib.sha256((assets/'style.css').read_bytes()).hexdigest()
                self.assertNotEqual(changed,style)
                self.assertIn(f'href="style.css?v={changed}"',second)
                self.assertIn(f'src="filter.js?v={script}"',second)
                self.assertNotIn(f'href="style.css?v={style}"',second)
                with (assets/'filter.js').open('ab') as f:
                    f.write(b'\n/* script cache witness */\n')
                build(manifest,root/'third')
                third=(root/'third/index.html').read_text()
                changed_script=hashlib.sha256((assets/'filter.js').read_bytes()).hexdigest()
                self.assertNotEqual(changed_script,script)
                self.assertIn(f'href="style.css?v={changed}"',third)
                self.assertIn(f'src="filter.js?v={changed_script}"',third)
                self.assertNotIn(f'src="filter.js?v={script}"',third)
                self.assertNotIn('href="https://',second)
                self.assertNotIn('src="https://',second)

    def test_published_snapshot_matches_renderer_and_filters(self):
        from public_audit import render_public
        with tempfile.TemporaryDirectory() as tmp:
            output=Path(tmp)/'site'
            render_public(ROOT/'docs/data',output)
            for name in ('index.html','style.css','filter.js','methodology.html'):
                self.assertEqual((output/name).read_bytes(),(ROOT/'docs'/name).read_bytes())
            page=(output/'index.html').read_text()
            self.assertIn('id="kind"',page)
            self.assertIn('id="reset"',page)
            self.assertIn('data-kind="static_indicator"',page)
            self.assertIn('data-kind="heuristic"',page)
            self.assertIn('Runtime behavior is untested',page)
            self.assertIn("connect-src 'none'",page)
            self.assertIn('Release monitoring',page)
            self.assertIn('Scopes may overlap',page)

    def test_private_fictional_review_preview_and_binding(self):
        import base64
        from public_audit import canonical, render_public, write_data, REGISTRY
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            records={}
            for version in ("1.0.0","1.1.0"):
                row={"schema_version":1,"artifact_id":"fictional-demo-harness",
                     "version":version,"package":"fictional-demo-harness","os":"linux","cpu":"x64",
                     "source_url":REGISTRY+"fictional-demo-harness/-/fictional-demo-harness-"+version+".tgz",
                     "archive_sha256":"a"*64,"artifact_sha256":"a"*64,"report_sha256":"b"*64,
                     "registry_integrity":"sha512-"+base64.b64encode(bytes(64)).decode(),
                     "scope":"verified-tgz-all-regular-members","scanner_version":"1","ruleset_version":"1",
                     "limits_sha256":"c"*64,"released_at":None,"release_source_url":None,
                     "scanned_at":"2026-01-01T00:00:00Z",
                     "coverage":{"complete":True,"scanned_files":1,"scanned_bytes":12,"skipped_count":0},
                     "observations":[]}
                records[row["artifact_id"]+"--"+version+".json"]=(row,canonical(row))
            data=root/"data"
            write_data(data,records,{})
            record=records["fictional-demo-harness--1.1.0.json"][1]
            review={"record_sha256":hashlib.sha256(record).hexdigest(),"reviewed_at":"2026-01-02T00:00:00Z",
                    "approved":True,"model":"Fictional reviewer","likelihood":"high",
                    "trust_boundary":{"status":"appears_exceeded","summary":"Fictional boundary exceeded."},
                    "rationale":"Fictional reasoning <example>.",
                    "evidence":[{"kind":"static","receipt_sha256":"d"*64,"summary":"Fictional capability."},
                                {"kind":"syscall","receipt_sha256":"e"*64,"summary":"Fictional observed event."}]}
            doc={"schema_version":1,"synthetic":True,"reviews":[review]}
            path=root/"reviews.json"
            path.write_text(json.dumps(doc))
            out=root/"preview"
            render_public(data,out,path,synthetic=True)
            html=(out/"index.html").read_text()
            self.assertIn("SYNTHETIC DEMONSTRATION",html)
            self.assertIn("High assessed likelihood",html)
            self.assertIn("Appears to exhibit spyware-like behavior.",html)
            self.assertIn("Not assessed",html)
            self.assertIn("Fictional reasoning &lt;example&gt;.",html)
            self.assertIn("d"*64,html)
            self.assertNotIn("Fictional reasoning <example>.",html)
            self.assertIn("model reasoning",html.lower())
            self.assertTrue((out/"methodology.html").is_file())
            with self.assertRaises(ValueError):render_public(data,root/"not-public",path)
            for n, changed in enumerate((
                {**review,"record_sha256":"f"*64},
                {**review,"approved":False},
                {**review,"evidence":review["evidence"][:1]},
                {**review,"likelihood":"very_high"},
                {**review,"trust_boundary":{"status":"unclear","summary":"Unclear."}},
                {**review,"evidence":[review["evidence"][0],{**review["evidence"][1],"receipt_sha256":"d"*64}]}
            )):
                path.write_text(json.dumps({**doc,"reviews":[changed]}))
                with self.assertRaises(ValueError):render_public(data,root/f"refused-{n}",path,synthetic=True)

    def test_extract_regular(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp)
            z=base/'x.zip'
            with zipfile.ZipFile(z,'w') as f: f.writestr('sub/test','yes')
            extract_zip(z,base/'out')
            self.assertEqual((base/'out/sub/test').read_text(),'yes')
    def test_extract_tgz_ordinary(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp)
            z=base/'x.tgz'
            with tarfile.open(z,'w:gz',format=tarfile.USTAR_FORMAT) as t:
                item=tarfile.TarInfo('package/bin'); item.size=3
                t.addfile(item,io.BytesIO(b'yes'))
            extract_tgz(z,base/'out')
            self.assertEqual((base/'out/package/bin').read_bytes(),b'yes')
    def test_reject_tgz_links_traversal_duplicates(self):
        for names,link in [(['../escape'],False),(['file'],True),(['A','a'],False)]:
            with self.subTest(names=names,link=link), tempfile.TemporaryDirectory() as tmp:
                base=Path(tmp); z=base/'x.tgz'
                with tarfile.open(z,'w:gz',format=tarfile.USTAR_FORMAT) as t:
                    for name in names:
                        item=tarfile.TarInfo(name)
                        if link:
                            item.type=tarfile.SYMTYPE; item.linkname='../escape'
                        t.addfile(item)
                with self.assertRaises(ValueError): extract_tgz(z,base/'out')
                self.assertFalse((base/'escape').exists())
    def test_hash_tamper_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp)
            import shutil
            shutil.copytree(ROOT/'dashboard/demo',base/'demo')
            p=base/'demo/1.0.0.json'
            p.write_text(p.read_text()+' ')
            with self.assertRaises(ValueError): build(base/'demo/manifest.json',base/'out')
            self.assertFalse((base/'out').exists())

if __name__=='__main__': unittest.main()
