"""Regression tests for the evidence reader, using synthetic tool output only."""

import io
import json
import evidence as e
import raster
import png_probe
import streams
from functools import lru_cache
from contextlib import redirect_stdout
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest
import zlib

from evidence import METHODS, ReviewRequired, check_evidence, check_overlay, check_tests, check_vcard


def synthetic_report():
    cases = [
        {"nodeType": "Test Case", "name": method + "()", "durationInSeconds": 2.0, "result": "Passed",
         "nodeIdentifier": "QualificationTests/" + method + "()"}
        for method in METHODS
    ]
    return {
        "devices": [{"deviceId": "synthetic", "osVersion": "27.0"}],
        "testNodes": [{"nodeType": "Unit test bundle", "name": "QualificationTests",
                       "children": [{"nodeType": "Test Suite", "children": cases}]}],
    }


def synthetic_pair():
    records = []
    for index, title in enumerate(("Project Lead", "Studio Lead"), 1):
        records.extend(["BEGIN:VCARD", "VERSION:3.0", "N:Vale;Mira;;;", "FN:Mira Vale",
                        "ORG:Cypress Example Works;", "TITLE:" + title,
                        f"EMAIL;type=INTERNET;type=WORK;type=pref:alias{index}@example.org", "END:VCARD"])
    return ("\r\n".join(records) + "\r\n").encode("ascii")


def synthetic_png():
    def chunk(kind, payload):
        return (struct.pack(">I", len(payload)) + kind + payload +
                struct.pack(">I", zlib.crc32(kind + payload)))

    header = struct.pack(">IIBBBBB", 1050, 600, 8, 0, 0, 0, 0)
    blank = zlib.compress(bytes(1051 * 600))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header)
            + chunk(b"IDAT", blank) + chunk(b"IEND", b""))


class TestInventory(unittest.TestCase):
    def setUp(self):
        self.report = synthetic_report()
        self.cases = self.report["testNodes"][0]["children"][0]["children"]
        self.summary = {"result": "Passed", "totalTestCount": 6, "passedTests": 6,
                        "failedTests": 0, "skippedTests": 0, "expectedFailures": 0}

    def check(self):
        with redirect_stdout(io.StringIO()):
            check_tests(self.report, self.summary, "synthetic", "27.0")

    def test_exact_inventory(self):
        self.check()

    def test_missing(self):
        self.cases.pop()
        self.assertRaises(ReviewRequired, self.check)

    def test_duplicate(self):
        self.cases[2] = deepcopy(self.cases[0])
        self.assertRaises(ReviewRequired, self.check)

    def test_unexpected(self):
        self.cases.append(dict(self.cases[0], name="testExtra()"))
        self.assertRaises(ReviewRequired, self.check)

    def test_wrong_suite(self):
        self.cases[0]["nodeIdentifier"] = "Other/" + self.cases[0]["name"]
        self.assertRaises(ReviewRequired, self.check)

    def test_wrong_bundle(self):
        self.report["testNodes"][0]["name"] = "Other"
        self.assertRaises(ReviewRequired, self.check)

    def test_wrong_destination(self):
        self.report["devices"][0]["deviceId"] = "different"
        self.assertRaises(ReviewRequired, self.check)

    def test_repetition_ancestor(self):
        self.report['testNodes'][0]['children'][0]['nodeType']='Repetition'
        self.assertRaises(ReviewRequired,self.check)

    def test_wrong_leaf_url(self):
        self.cases[0]['nodeIdentifierURL']=e.method_url(METHODS[1])
        self.assertRaises(ReviewRequired,self.check)

    def test_conflicting_parent(self):
        self.report['testNodes'][0]['result']='Failed'
        self.assertRaises(ReviewRequired,self.check)

    def test_mismatched_summary_device(self):
        self.summary['devicesAndConfigurations']=[{'device':{'deviceId':'different'}}]
        self.assertRaises(ReviewRequired,self.check)

    def test_summary_claims_success_despite_failures(self):
        self.summary['testFailures']=[{'failureText':'unexpected'}]
        self.assertRaises(ReviewRequired,self.check)

    def test_nonpass(self):
        for status in ("Skipped", "Failed", "Expected Failure", "Unknown"):
            with self.subTest(status=status):
                self.cases[0]["result"] = status
                self.assertRaises(ReviewRequired, self.check)

    def test_retry(self):
        self.cases[0]["children"] = [{"nodeType": "Test Case Run"}]
        self.assertRaises(ReviewRequired, self.check)

    def test_inconsistent_summary(self):
        self.summary["skippedTests"] = 1
        self.assertRaises(ReviewRequired, self.check)


    def test_C1_duration(self):
        for time in (-1, None, float('nan'), float('inf'), True, '0.2', 481):
            with self.subTest(value=time):
                self.cases[0]['durationInSeconds'] = time
                self.assertRaises(ReviewRequired, self.check)

    def test_C2_hidden_repetition(self):
        self.cases[0]['children'] = [dict(nodeType="Repetition", name="retry")]
        self.assertRaises(ReviewRequired, self.check)

    def test_boolean_summary(self):
        self.summary['skippedTests'] = False
        self.assertRaises(ReviewRequired, self.check)


def chunk(kind, data):
    return struct.pack(">I",len(data))+kind+data+struct.pack(">I",zlib.crc32(kind+data))


def make_png(compressed):
    return (b"\x89PNG\r\n\x1a\n"+chunk(b'IHDR',struct.pack('>IIBBBBB',1050,600,8,2,0,0,0))+
            chunk(b'IDAT', compressed)+chunk(b'IEND',b''))


@lru_cache(maxsize=1)
def source_hash():
    source=(Path(__file__).resolve().parents[1]/'next_native/D01.bin').read_bytes()
    return raster.rgba_digest(raster.rgb(source))


@lru_cache(maxsize=1)
def sample():
    data = (Path(__file__).resolve().parents[1]/'next_native/D01.bin').read_bytes()
    # A second implementation of the integer frame convention for this test vector.
    buf = bytearray(raster.rgb(data))
    for l,t,r,b in [(48,286,527,316),(48,346,557,376),(48,406,430,444)]:
        for y in range(t-3,b+3):
            for x in range(l-3,r+3):
                if l+2<=x<r-2 and t+2<=y<b-2:
                    continue
                i = (1050*y+x)*3
                buf[i:i+3] = bytes([230,64,0] if l<=x<r and t<=y<b else [0,128,230])
    return make_png(zlib.compress(b''.join(b'\0'+buf[i:i+3150] for i in range(0,len(buf),3150))))


class TestReceipts(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.fixtures = {"D01":(42,"a"*64),"D08-back":(39,"b"*64)}
        self.groups = []
        self.files = {}
        self.times = dict.fromkeys(METHODS,2.)
        self.lines = [[] for _ in METHODS]
        for method in METHODS:
            self.groups.append(dict(testIdentifier='QualificationTests/'+method+'()',testIdentifierURL=e.method_url(method),attachments=[]))
        self.lines[0].append('B14 D01 bytes=42 w=300 h=171 hash='+'a'*64)
        self.lines[0].extend(f'B14 exif={i} w=300 h=171 mae=0.1' for i in range(1,9))
        pair=synthetic_pair()
        self.add_file(1,'B37-synthetic-pair.bin',pair)
        self.lines[1]=['B37 authBefore=0 authAfter=0',f'B37 bytes={len(pair)} SHA256={sha256(pair).hexdigest()}',
                       'B37 version3=2 version4=0']
        for mode in ('true','false'):
            for owner,key in (("P1","D01"),("P3","D08-back")):
                n,d=self.fixtures[key]
                self.lines[2].append(f'B28 inline={mode} alias={owner} fixture={key} bytes={n} hash={d}')
            for phase in ('true','false'):
                for kind in (['db','shm','wal']+(['assetA','assetB'] if mode=='false' else [])):
                    self.lines[2].append(f'B41 inline={mode} writing={phase} kind={kind} state=recognized class=complete backup=eligible')
            for i in range(1,4):
                tag=f'B17-D01-v3-correction-{mode}-r{i}'
                self.lines[3].append(tag+' observations=8 requestSeconds=0.1')
                for field,coords in [('work','48,286,479,30'),('mobile','48,346,509,30'),('email','48,406,382,38')]:
                    self.lines[3].append(f'{tag} field={field} box={coords}')
                    self.lines[3].append(f'{tag} field={field} exactCount=1 validBoxes=1 iou=1.0 match=true')
                self.add_file(3,tag+'.png',sample())
                self.lines[3].append(tag+' baseRGBA='+source_hash()+' profile='+raster.SRGB+' roundtrip=true')
                self.lines[3].append(tag+' annotatedRGBA='+raster.rgba_digest(raster.rgb(sample())))
                self.lines[3].append(tag+' overlaySHA256='+sha256(sample()).hexdigest())
                props = "match.same.absent.absent.absent.absent.absent.plain.clear"
                ticket = png_probe.binding(tag, sha256(sample()).hexdigest(),
                                           raster.rgba_digest(raster.rgb(sample())), props)
                self.lines[3].append(f"{tag} imageIO={props} binding={ticket}")
            self.lines[3].append(f'B17 correction={mode} completeTrials=3/3')
            for stage,n,alias in [('beforeSave',1,'R1'),('afterSave',2,'R1'),('reassign',2,'R2'),('delete',2,'absent')]:
                placed=0 if mode=='true' else 1 if stage=='delete' else 2
                self.lines[4].append(f'B29 inline={mode} boundary={stage} generation={n} receipts={n} owner={alias} exact=true sameStore=true checkedFiles={placed}')
        for name in ('valid','empty','truncated','garbage','oversized'):
            self.lines[5].append('B14 case='+name+' decision='+('allow' if name=='valid' else 'refuse'))
        self.paths = []
        for i,method in enumerate(METHODS):
            data = ('BCSL2 '+method+'\n'+'\n'.join(self.lines[i])+'\n').encode()
            self.paths.append(self.add_file(i,'BCSL-'+method+'.txt',data))
        self.save()

    def add_file(self,i,name,data):
        p=self.directory/('blob'+str(len(self.files)))
        self.files[name]=p
        p.write_bytes(data)
        self.groups[i]['attachments'].append(dict(exportedFileName=p.name,suggestedHumanReadableName=name,
            isAssociatedWithFailure=False,deviceId='synthetic',deviceName='Synthetic phone',
            configurationName='Test Scheme Action',timestamp=1700000000.25))
        return p

    def save(self):
        (self.directory/'manifest.json').write_text(json.dumps(self.groups))

    def check(self):
        with redirect_stdout(io.StringIO()) as output:
            tokens = {(m,l):streams.challenge("synthetic",m,l,"close",sha256(p.read_bytes()).hexdigest())
                      for m,p in zip(METHODS,self.paths) for l in "oe"}
            check_evidence(self.directory,self.fixtures,self.times,"synthetic",tokens=tokens)
        return output.getvalue()

    def mutate(self,i,old,new):
        p=self.paths[i]
        text=p.read_text()
        self.assertIn(old,text)
        p.write_text(text.replace(old,new,1))

    def rejects(self,i,old,new):
        self.mutate(i,old,new)
        self.assertRaises(ReviewRequired,self.check)

    def test_valid_method_partition_and_redaction(self):
        result=self.check()
        self.assertIn("producerFields=0",result)
        self.assertEqual(result.count('Verified receipt'),6)
        self.assertNotIn("example.org",result)

    def test_C3_corrupt_idat_valid_crc(self):
        self.assertRaises(ValueError,raster.rgb,make_png(b'invalid'))

    def test_bad_png_filters_lengths_and_trailers(self):
        raw=bytes(3151*600)
        for compressed in [zlib.compress(raw[:-1]),zlib.compress(raw+b'x'),zlib.compress(b'\5'+raw[1:]),
                           zlib.compress(raw)+b'tail',zlib.compress(raw)[:-2],zlib.compress(raw*2)]:
            self.assertRaises(ValueError,raster.rgb,make_png(compressed))

    def test_truncated_overlay(self):
        self.assertRaises(ValueError,raster.rgb,sample()[:24])

    def test_C4_count(self):
        self.rejects(3,'observations=8','observations=0')

    def test_C4_count_absent(self):
        self.rejects(3,'observations=8 ','')

    def test_C4_blank_png_with_matching_hash(self):
        name='B17-D01-v3-correction-true-r1.png'
        wrong=make_png(zlib.compress(bytes(3151*600)))
        self.files[name].write_bytes(wrong)
        self.rejects(3,sha256(sample()).hexdigest(),sha256(wrong).hexdigest())

    def test_valid_png_wrong_marker(self):
        rgb=bytearray(raster.rgb(sample()))
        i=(1050*286+48)*3
        rgb[i:i+3]=bytes([1,2,3])
        png=make_png(zlib.compress(b''.join(b'\0'+rgb[k:k+3150] for k in range(0,len(rgb),3150))))
        self.files['B17-D01-v3-correction-true-r1.png'].write_bytes(png)
        self.rejects(3,sha256(sample()).hexdigest(),sha256(png).hexdigest())

    def test_C5_nonfinite(self):
        self.rejects(3,'requestSeconds=0.1','requestSeconds=1e309')

    def test_C5_overbudget(self):
        self.rejects(3,'requestSeconds=0.1','requestSeconds=3')

    def test_C6_contradiction(self):
        self.rejects(2,'state=recognized class=complete','state=missing class=complete')

    def test_C6_missing_asset(self):
        self.rejects(2,'kind=assetA','kind=assetB')

    def test_C6_weaker_class_is_mismatch(self):
        self.mutate(2,'class=complete','class=firstUnlock')
        self.assertRaises(e.BehaviorMismatch,self.check)

    def test_C6_missing_key_is_unresolved(self):
        self.mutate(2,'state=recognized class=complete','state=missing class=unavailable')
        self.assertIn('UNRESOLVED',self.check())

    def test_C6_missing_wal_reported_separately(self):
        self.mutate(2,'kind=wal state=recognized class=complete backup=eligible',
                    'kind=wal state=fileAbsent class=unavailable backup=unreported')
        self.assertIn('UNRESOLVED',self.check())

    def test_C7_derivative(self):
        self.rejects(0,'w=300 h=171','w=2 h=1')

    def test_C8_extra_malformed(self):
        self.rejects(0,'B14 exif=1','B14 exif=1 w=300 h=171 mae=bad\nB14 exif=1')

    def test_C8_legacy_console_rejected(self):
        self.assertRaises(ReviewRequired,e.reject_unattributed,"diagnostic\n  B14 exif=7 extra")
        self.assertRaises(ReviewRequired,e.reject_unattributed,"  B17malformed")
        e.reject_unattributed("normal xcode output")

    def test_access_error_is_instrument_failure(self):
        self.rejects(2,'state=recognized class=complete backup=eligible',
                     'state=accessError class=unavailable backup=error')

    def test_non_test_file_under_different_alias(self):
        self.groups[1]['attachments'][0]['exportedFileName']=self.groups[3]['attachments'][0]['exportedFileName']
        self.save()
        self.assertRaises(ReviewRequired,self.check)

    def test_unrelated_row(self):
        self.rejects(1,'B37 bytes','B99 ignored=1\nB37 bytes')

    def test_manifest_path(self):
        self.groups[1]['attachments'][0]['exportedFileName']='../receipt'
        self.save()
        self.assertRaises(ReviewRequired,self.check)

    def test_payload_swap(self):
        self.rejects(0,METHODS[0],METHODS[5])

    def test_manifest_wrong_method(self):
        a,b=self.groups[0],self.groups[2]
        a['attachments'],b['attachments']=b['attachments'],a['attachments']
        self.save()
        self.assertRaises(ReviewRequired,self.check)

    def test_manifest_bad_identifier_url(self):
        self.groups[3]['testIdentifierURL']='test://target/QualificationTests/'+METHODS[1]
        self.save()
        self.assertRaises(ReviewRequired,self.check)

    def test_orphan_attachment(self):
        (self.directory/'junk').write_bytes(b'unknown')
        self.assertRaises(ReviewRequired,self.check)

    def test_duplicate_manifest_key(self):
        self.assertRaises(ReviewRequired,json.loads,'{"key":1,"key":2}',object_pairs_hook=e.no_duplicates)

    def test_missing_overlay(self):
        self.files['B17-D01-v3-correction-true-r1.png'].unlink()
        self.assertRaises(ReviewRequired,self.check)

    def test_changed_attachment(self):
        self.files['B37-synthetic-pair.bin'].write_bytes(b'changed')
        self.assertRaises(ReviewRequired,self.check)

    def test_reopen_stale_receipt(self):
        self.rejects(4,'receipts=2','receipts=1')

    def test_image_false_accept(self):
        self.rejects(5,'case=empty decision=refuse','case=empty decision=allow')

    def test_bad_receipts(self):
        for i,old,new in [(0,"exif=8","exif=1"),(0,"mae=0.1","mae=10.0"),(2,"alias=P3","alias=P1"),
                          (1,"authAfter=0","authAfter=3"),(3,"iou=1.0","iou=0.49"),(3,"r3","r2"),
                          (3,"box=48","box=140"),(3,"box=48","box=1100"),(3,"completeTrials=3","completeTrials=2")]:
            with self.subTest(old=old):
                pristine=self.paths[i].read_bytes()
                self.rejects(i,old,new)
                self.paths[i].write_bytes(pristine)

    def test_reject_misleading_metadata(self):
        for key,value in [('deviceId','other'),('isAssociatedWithFailure',True),('isAssociatedWithFailure',0),
                          ('configurationName','Other'),('deviceName','Different'),('deviceId',''),
                          ('timestamp',float('nan')),('timestamp',True),('extraKey',1)]:
            with self.subTest(key=key,value=value):
                entry=self.groups[0]['attachments'][0]
                initial=dict(entry)
                entry[key]=value
                self.save()
                self.assertRaises(ReviewRequired,self.check)
                self.groups[0]['attachments'][0]=initial

    def test_missing_device(self):
        del self.groups[0]['attachments'][0]['deviceId']
        self.save()
        self.assertRaises(ReviewRequired,self.check)

    def test_lookalike_url(self):
        self.groups[0]['testIdentifierURL']='test://wrong/project/target/QualificationTests/'+METHODS[0]
        self.save()
        self.assertRaises(ReviewRequired,self.check)

    def test_suffix_spoof(self):
        self.groups[0]['attachments'][0]['suggestedHumanReadableName']+='_spoof'
        self.save()
        self.assertRaises(ReviewRequired,self.check)

    def test_manifest_xcode_name_shapes(self):
        tag='_0_12345678-ABCD-4321-ABCD-123456789012'
        for g in self.groups:
            for entry in g['attachments']:
                k=entry['suggestedHumanReadableName']
                entry['suggestedHumanReadableName']=k+tag+'.'+k.rsplit('.',1)[1]
        self.save()
        self.assertEqual(self.check().count('Verified receipt'),6)
        self.assertTrue(e.matches_name('example'+tag+'.png','example.png'))
        self.assertFalse(e.matches_name('example'+tag+'.txt','example.png'))

    def test_malformed_png_metadata(self):
        for key,value in [(b'eXIf',b'not TIFF'),(b'iCCP',b'not a profile'),(b'gAMA',b'bad'),
                          (b'cICP',bytes([1,1,1,1])),(b'pHYs',struct.pack('>IIB',1,2,0)),
                          (b'sRGB',b'\xff'),(b'cHRM',b'x'*32),(b'sBIT',b'\x01'*3)]:
            with self.subTest(key=key):
                self.assertRaises(ValueError,raster.rgb,sample()[:33]+chunk(key,value)+sample()[33:])

    def test_png_color_metadata(self):
        c=chunk(b'sRGB',b'\0')
        self.assertEqual(raster.rgb(sample()),raster.rgb(sample()[:33]+c+sample()[33:]))
        self.assertRaises(ValueError,raster.rgb,sample()[:33]+c+c+sample()[33:])
        self.assertRaises(ValueError,raster.rgb,sample()[:-12]+c+sample()[-12:])

    def test_unbound_profile(self):
        c=bytearray(132)
        c[:4]=struct.pack('>I',len(c))
        c[36:40]=b'acsp'
        c[16:20]=b'RGB '
        profile=chunk(b'iCCP',b'sRGB\0\0'+zlib.compress(bytes(c)))
        self.assertRaises(ValueError,raster.rgb,sample()[:33]+profile+sample()[33:],'none')

    def test_nonopaque_alpha(self):
        rgb=raster.rgb(sample())
        a=bytearray(b'\xff'*(1050*600*4))
        for i in range(3):
            a[i::4]=rgb[i::3]
        def rgba():
            header=chunk(b'IHDR',struct.pack('>IIBBBBB',1050,600,8,6,0,0,0))
            body=zlib.compress(b''.join(b'\0'+a[i:i+4200] for i in range(0,len(a),4200)))
            return sample()[:8]+header+chunk(b'IDAT',body)+chunk(b'IEND',b'')
        self.assertEqual(raster.rgb(rgba()),rgb)
        self.assertEqual(raster.rgba_digest(rgb),sha256(a).hexdigest())
        a[3]=254
        self.assertRaises(ValueError,raster.rgb,rgba())

    def test_changed_native_base(self):
        self.rejects(3,source_hash(),'0'*64)

    def test_apple_png_replay_failure(self):
        self.rejects(3,'roundtrip=true','roundtrip=false')

    def test_store_changed(self):
        self.rejects(4,'sameStore=true','sameStore=false')

    def test_lost_external_version(self):
        self.rejects(4,'checkedFiles=2','checkedFiles=1')

    def test_inactive_class_mismatch(self):
        self.mutate(2,'class=complete','class=whenInactive')
        self.assertRaises(e.BehaviorMismatch,self.check)

    def test_injected_property(self):
        self.assertRaises(ReviewRequired,check_vcard,synthetic_pair().replace(b"END:VCARD",b"NOTE:unexpected\r\nEND:VCARD"))

    def test_permuted_aliases(self):
        data=synthetic_pair().replace(b"alias1",b"temp").replace(b"alias2",b"alias1")
        self.assertRaises(ReviewRequired,check_vcard,data.replace(b"temp",b"alias2"))


if __name__=='__main__':
    unittest.main()
