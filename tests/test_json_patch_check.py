from __future__ import annotations

import contextlib
import copy
import io
import json
import subprocess
import sys
import unittest
from unittest.mock import patch

from json_patch_check import (InputError, PointerError, apply_json_patch, apply_merge_patch,
    evaluate_pointer, json_equal, lint_json_patch, lint_merge_patch_static,
    loads_strict_json, parse_array_index, parse_pointer)
from json_patch_check.cli import main

class Checks(unittest.TestCase):
    def codes(self, findings): return [f.code for f in findings]
    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try: code = main(list(args))
            except SystemExit as exc: code = exc.code
        return code, out.getvalue(), err.getvalue()
    def pointer_error(self, value, code, fragment=False):
        with self.assertRaises(PointerError) as caught: parse_pointer(value, fragment)
        self.assertEqual(caught.exception.code, code)
    def test_rfc6901_section5_all_twelve_json_string_pointers(self):
        doc = {'foo':['bar','baz'], '':0, 'a/b':1, 'c%d':2, 'e^f':3, 'g|h':4, 'i\\j':5, 'k"l':6, ' ':7, 'm~n':8}
        for p, value in [('',doc),('/foo',['bar','baz']),('/foo/0','bar'),('/',0),('/a~1b',1),('/c%d',2),('/e^f',3),('/g|h',4),('/i\\j',5),('/k"l',6),('/ ',7),('/m~0n',8)]: self.assertEqual(evaluate_pointer(doc, parse_pointer(p)), value)
    def test_rfc6901_section6_all_twelve_uri_fragment_pointers(self):
        doc = {'foo':['bar','baz'], '':0, 'a/b':1, 'c%d':2, 'e^f':3, 'g|h':4, 'i\\j':5, 'k"l':6, ' ':7, 'm~n':8}
        for p, value in [('#',doc),('#/foo',['bar','baz']),('#/foo/0','bar'),('#/',0),('#/a~1b',1),('#/c%25d',2),('#/e%5Ef',3),('#/g%7Ch',4),('#/i%5Cj',5),('#/k%22l',6),('#/%20',7),('#/m~0n',8)]: self.assertEqual(evaluate_pointer(doc, parse_pointer(p, True)), value)
    def test_rfc6901_escape_ordering_and_nul_codepoint(self):
        for p, token in [('/~01','~1'),('/~10','/0'),('/~0~1','~/')]: self.assertEqual(parse_pointer(p), (token,))
        doc, findings = loads_strict_json('{"\\u0000": 1}')
        self.assertFalse(findings)
        self.assertEqual(evaluate_pointer(doc, parse_pointer('/\u0000')), 1)
    def test_rfc6901_fail_closed_syntax_and_uri_fragment_rejections(self):
        for p in ['foo','#/foo']: self.pointer_error(p, 'invalid_pointer_prefix')
        for p in ['/~','/~2','/~~']: self.pointer_error(p, 'invalid_tilde_escape')
        for p in ['#/%','#/%ZZ']: self.pointer_error(p, 'invalid_uri_percent_encoding', True)
        for p in ['#/a b','#/a^b']: self.pointer_error(p, 'invalid_uri_fragment_char', True)
        for p in ['#/%FF','#/%C3%28']: self.pointer_error(p, 'invalid_uri_utf8', True)
        self.assertEqual(parse_pointer('#/a%2Fb', True), ('a','b'))
    def test_rfc6901_array_index_abnf_and_dash_on_array_vs_object(self):
        for p in ['0','10']: self.assertEqual(parse_array_index(p), int(p))
        for p in ['01','00','-1','+0',' 0','٠']:
            with self.assertRaises(PointerError) as e: parse_array_index(p)
            self.assertEqual(e.exception.code, 'invalid_array_index')
        for doc, p, code in [([], '/-', 'dash_index_not_allowed'),([], '/0','array_index_out_of_bounds'),(1,'/a','invalid_target_container')]:
            with self.assertRaises(PointerError) as e: evaluate_pointer(doc, parse_pointer(p))
            self.assertEqual(e.exception.code, code)
        self.assertEqual(evaluate_pointer({'-':42}, ('-',)), 42)
    def test_strict_json_duplicate_keys_and_nonstandard_constants(self):
        _, f = loads_strict_json('[{"op":1,"op":2,"op":3,"x":{"a/b":1,"a/b":2}}]', 'patch', True)
        self.assertEqual([(x.op_index,x.path) for x in f], [(0,'/0/op'),(0,'/0/op'),(0,'/0/x/a~1b')])
        _, f = loads_strict_json('{"a":1,"a":2,"nested":{"~key":1,"~key":2}}', 'target')
        self.assertEqual([(x.code,x.op_index,x.path) for x in f], [('duplicate_object_key',None,'/a'),('duplicate_object_key',None,'/nested/~0key')])
        for value in ['NaN','Infinity','-Infinity']:
            with self.assertRaises(InputError): loads_strict_json(value)
    def test_rfc6902_appendix_a1_to_a10_and_a16(self):
        cases = [({'foo':'bar'},[{'op':'add','path':'/baz','value':'qux'}],{'foo':'bar','baz':'qux'}),({'foo':['bar','baz']},[{'op':'add','path':'/foo/1','value':'qux'}],{'foo':['bar','qux','baz']}),({'foo':'bar','baz':'qux'},[{'op':'remove','path':'/baz'}],{'foo':'bar'}),({'foo':['bar','qux','baz']},[{'op':'remove','path':'/foo/1'}],{'foo':['bar','baz']}),({'foo':'bar'},[{'op':'replace','path':'/foo','value':'baz'}],{'foo':'baz'}),({'foo':{'bar':'baz'},'qux':{'corge':'grault'}},[{'op':'move','from':'/foo/bar','path':'/qux/thud'}],{'foo':{},'qux':{'corge':'grault','thud':'baz'}}),({'foo':['all','grass','cows','eat']},[{'op':'move','from':'/foo/1','path':'/foo/3'}],{'foo':['all','cows','eat','grass']}),({'baz':'qux','foo':['a',2,'c']},[{'op':'test','path':'/baz','value':'qux'},{'op':'test','path':'/foo/1','value':2}],{'baz':'qux','foo':['a',2,'c']}),({'foo':['bar']},[{'op':'add','path':'/foo/-','value':['abc','def']}],{'foo':['bar',['abc','def']]})]
        for target, ops, expected in cases: self.assertEqual(apply_json_patch(target,ops)[:2], (True,expected))
        self.assertIn('test_failed', self.codes(apply_json_patch({'a':1},[{'op':'test','path':'/a','value':2}])[3]))
        self.assertIn('path_not_found', self.codes(apply_json_patch({},[{'op':'add','path':'/a/b','value':1}])[3]))
    def test_rfc6902_appendix_a11_to_a15(self):
        ok, result, _, findings = apply_json_patch({'foo':'bar'}, [{'op':'add','path':'/baz','value':'qux','xyz':123}])
        self.assertTrue(ok); self.assertEqual(result['baz'],'qux'); self.assertIn('unrecognized_op_member',self.codes(findings))
        self.assertIn('path_not_found',self.codes(apply_json_patch({},[{'op':'remove','path':'/x'}])[3]))
        self.assertIn('duplicate_object_key',self.codes(loads_strict_json('[{"op":"add","op":"remove"}]','patch',True)[1]))
        self.assertTrue(apply_json_patch({'~1':1},[{'op':'test','path':'/~01','value':1}])[0])
        self.assertFalse(apply_json_patch({'x':10},[{'op':'test','path':'/x','value':'10'}])[0])
    def test_rfc6902_static_lint_all_structural_errors(self):
        for obj, code in [({},'patch_not_array'),([1],'op_not_object'),([{}],'missing_op'),([{'op':1}],'invalid_op_type'),([{'op':'x'}],'unsupported_op'),([{'op':'remove'}],'missing_path'),([{'op':'remove','path':1}],'invalid_path_type'),([{'op':'add','path':''}],'missing_value'),([{'op':'move','path':''}],'missing_from'),([{'op':'copy','path':'','from':1}],'invalid_from_type'),([{'op':'remove','path':'#/a'}],'invalid_pointer_prefix'),([{'op':'copy','path':'','from':'#/a'}],'invalid_pointer_prefix'),([{'op':'remove','path':'','extra':1}],'unrecognized_op_member'),([{'op':'add','path':'','value':1,'extra':1}],'unrecognized_op_member')]: self.assertIn(code,self.codes(lint_json_patch(obj)))
    def test_rfc6902_root_operations_add_replace_remove_move(self):
        for op in ['add','replace']: self.assertEqual(apply_json_patch({},[{'op':op,'path':'','value':1}])[:2],(True,1))
        self.assertIn('cannot_remove_root',self.codes(apply_json_patch({},[{'op':'remove','path':''}])[3]))
        self.assertTrue(apply_json_patch({},[{'op':'move','from':'','path':''}])[0])
        self.assertIn('move_into_child',self.codes(lint_json_patch([{'op':'move','from':'','path':'/a'}])))
    def test_rfc6902_move_proper_prefix_sibling_and_array_shift(self):
        def move(a,b): return [{'op':'move','from':a,'path':b}]
        self.assertIn('move_into_child',self.codes(lint_json_patch(move('/a','/a/b'))))
        self.assertEqual(apply_json_patch({'a':1},move('/a','/ab'))[1],{'ab':1})
        self.assertTrue(apply_json_patch({'a':1},move('/a','/a'))[0]); self.assertFalse(apply_json_patch({},move('/a','/a'))[0])
        self.assertEqual(apply_json_patch({'arr':[1,2,3]},move('/arr/0','/arr/2'))[1],{'arr':[2,3,1]})
        self.assertIn('array_index_out_of_bounds',self.codes(apply_json_patch({'arr':[1,2,3]},move('/arr/0','/arr/3'))[3]))
    def test_rfc6902_copy_deep_copy_and_root_copy_isolation(self):
        ok, result, _, _ = apply_json_patch({'a':{'x':[1]}},[{'op':'copy','from':'/a','path':'/b'},{'op':'copy','from':'','path':'/backup'}])
        self.assertTrue(ok); result['b']['x'].append(2); self.assertEqual(result['a']['x'],[1]); self.assertNotIn('backup',result['backup'])
    def test_rfc6902_add_replace_remove_value_null_and_dash_rules(self):
        for op in ['add','replace','test']: self.assertTrue(apply_json_patch({'a':None},[{'op':op,'path':'/a','value':None}])[0])
        for path in ['/1','/-']: self.assertTrue(apply_json_patch([1],[{'op':'add','path':path,'value':2}])[0])
        self.assertFalse(apply_json_patch([1],[{'op':'add','path':'/2','value':2}])[0])
        for op in ['replace','remove','test']:
            item = {'op':op,'path':'/-','value':1}
            self.assertIn('dash_index_not_allowed',self.codes(apply_json_patch([1],[item])[3]))
            self.assertTrue(apply_json_patch({'-':1},[item])[0])
    def test_rfc6902_section4_6_json_equality_rules(self):
        for a,b in [(1,1.0),(0,-0.0),(None,None),({'a':1,'b':2},{'b':2,'a':1})]: self.assertTrue(json_equal(a,b))
        # Mixed Decimal (from loads_strict_json) and float (from json.loads) compare numerically.
        dec_point_one, _ = loads_strict_json('0.1')
        self.assertTrue(json_equal(0.1, dec_point_one))
        self.assertTrue(json_equal(dec_point_one, 0.1))
        self.assertTrue(apply_json_patch({'x': 0.1}, loads_strict_json('[{"op":"test","path":"/x","value":0.1}]')[0])[0])
        self.assertFalse(json_equal(float('nan'), dec_point_one))
        self.assertFalse(json_equal(float('inf'), dec_point_one))
        huge, findings = loads_strict_json('1e400')
        self.assertFalse(findings); self.assertTrue(json_equal(huge, huge)); self.assertTrue(json_equal(huge, 10**400))
        for a,b in [(10**20+1,float(10**20)),(True,1),(False,0),('10',10),(None,False),('é','e\u0301'),([1,2],[2,1])]: self.assertFalse(json_equal(a,b))
        for literal, wrong in [('1e-400', 0), ('9007199254740993.0', 9007199254740992)]:
            value, findings = loads_strict_json(literal)
            self.assertFalse(findings); self.assertFalse(json_equal(value, wrong))
            op, _ = loads_strict_json('[{"op":"test","path":"","value":' + literal + '}]')
            self.assertIn('test_failed', self.codes(apply_json_patch(wrong, op)[3]))
    def test_rfc6902_section5_atomic_rollback_on_later_op_failure(self):
        target = {'a':[1]}; original = copy.deepcopy(target)
        ok,result,index,_ = apply_json_patch(target,[{'op':'add','path':'/a/-','value':2},{'op':'replace','path':'/a/0','value':3},{'op':'test','path':'/a/0','value':1}])
        self.assertFalse(ok); self.assertEqual(index,2); self.assertEqual(result,original); self.assertEqual(target,original); self.assertIsNot(result,target)
    def test_rfc7396_appendix_a_all_fifteen_cases(self):
        cases = [('{"a":"b"}','{"a":"c"}','{"a":"c"}'),('{"a":"b"}','{"b":"c"}','{"a":"b","b":"c"}'),('{"a":"b"}','{"a":null}','{}'),('{"a":"b","b":"c"}','{"a":null}','{"b":"c"}'),('{"a":["b"]}','{"a":"c"}','{"a":"c"}'),('{"a":"c"}','{"a":["b"]}','{"a":["b"]}'),('{"a":{"b":"c"}}','{"a":{"b":"d","c":null}}','{"a":{"b":"d"}}'),('{"a":[{"b":"c"}]}','{"a":[1]}','{"a":[1]}'),('["a","b"]','["c","d"]','["c","d"]'),('{"a":"b"}','["c"]','["c"]'),('{"a":"foo"}','null','null'),('{"a":"foo"}','"bar"','"bar"'),('{"e":null}','{"a":1}','{"e":null,"a":1}'),('[1,2]','{"a":"b","c":null}','{"a":"b"}'),('{}','{"a":{"bb":{"ccc":null}}}','{"a":{"bb":{}}}')]
        for a,b,c in cases:
            target, patch, expected = map(json.loads,(a,b,c)); before = copy.deepcopy((target,patch)); self.assertEqual(apply_merge_patch(target,patch),expected); self.assertEqual((target,patch),before)
    def test_rfc7396_semantic_hazard_warnings_with_target(self):
        f = self.codes(lint_merge_patch_static({'a':None,'b':None,'c':[],'d':{},'e':1,'new':{}},{'a':{},'c':[1],'d':1,'e':{}}))
        self.assertEqual(f.count('merge_null_deletes_key'),2); self.assertEqual(f.count('merge_non_object_target_replaced'),1); self.assertEqual(f.count('merge_object_replaced_by_non_object'),1); self.assertIn('merge_array_replaced_whole',f)
    def test_rfc7396_semantic_hazard_warnings_static_without_target(self):
        self.assertEqual(set(self.codes(lint_merge_patch_static({'a':None,'b':[]}))), {'merge_null_deletes_key','merge_array_replaced_whole'})
        self.assertEqual(set(self.codes(lint_merge_patch_static([]))), {'merge_array_replaced_whole','merge_object_replaced_by_non_object'})
    def test_nesting_depth_guard(self):
        text = '['*140+'0'+']'*140; value = json.loads(text)
        self.assertIn('nesting_depth_exceeded',self.codes(loads_strict_json(text)[1]))
        with self.assertRaises(RecursionError): json_equal(value,value)
        nested = 1
        for _ in range(140): nested = {'a':nested}
        self.assertIn('nesting_depth_exceeded',self.codes(lint_merge_patch_static(nested)))
        with self.assertRaises(RecursionError): apply_merge_patch({},nested)
        target = {}; cursor = target
        for _ in range(100):
            cursor['a'] = {}; cursor = cursor['a']
        value = 0
        for _ in range(100): value = [value]
        original = copy.deepcopy(target)
        ok, result, index, findings = apply_json_patch(target, [{'op':'add','path':'/a'*100+'/v','value':value}])
        self.assertFalse(ok); self.assertEqual(index, 0); self.assertEqual(result, original); self.assertEqual(target, original)
        self.assertIn('nesting_depth_exceeded', self.codes(findings))
    def test_cli_missing_required_options_and_conflicting_flags_exit_2(self):
        for args in [(),('--mode','json-patch'),('--mode','merge-patch'),('--mode','json-patch','--pointer','/a'),('--mode','merge-patch','--pointer','/a'),('--mode','pointer'),('--mode','pointer','--pointer','','--patch','x'),('--mode','pointer','--pointer','','--expected','x')]: self.assertEqual(self.cli(*args)[0],2)
    def test_cli_unreadable_malformed_and_invalid_utf8_exit_2(self):
        for args in [('--mode','json-patch','--patch','missing'),('--mode','pointer','--pointer','','--target','missing'),('--mode','pointer','--pointer','','--target','samples/config_target.json','--expected','missing'),('--mode','pointer','--patch','samples/config_target.json'),('--mode','pointer','--patch','samples/valid_patch.json')]:
            code,_,err = self.cli(*args); self.assertEqual(code,2); self.assertIn('error:',err)
        for content in ['{','NaN','[]']:
            with patch('json_patch_check.cli.load_strict_json_file', side_effect=(lambda *a, **k: loads_strict_json(content))): self.assertEqual(self.cli('--mode','pointer','--patch','x')[0],2)
        with patch('json_patch_check.json_io.open', side_effect=UnicodeDecodeError('utf8',b'\xff',0,1,'bad')): self.assertEqual(self.cli('--mode','pointer','--patch','x')[0],2)
    def test_cli_json_patch_lint_only_and_apply_with_expected_verdicts(self):
        base = ('--mode','json-patch','--patch','samples/valid_patch.json')
        self.assertEqual(self.cli(*base)[0],0)
        self.assertEqual(self.cli('--mode','json-patch','--patch','samples/config_target.json')[0],1)
        self.assertEqual(self.cli(*base,'--target','samples/config_target.json','--expected','samples/expected_config.json')[0],0)
        self.assertIn('expected_mismatch',self.cli(*base,'--target','samples/config_target.json','--expected','samples/config_target.json')[1])
        self.assertEqual(self.cli('--mode','json-patch','--patch','samples/failing_atomic_patch.json','--target','samples/config_target.json')[0],1)
    def test_cli_merge_patch_default_vs_strict_verdicts(self):
        args = ('--mode','merge-patch','--patch','samples/merge_hazard_patch.json','--target','samples/config_target.json','--json')
        self.assertEqual(self.cli(*args)[0],0)
        code,out,_ = self.cli(*args,'--strict'); self.assertEqual(code,1); self.assertTrue(json.loads(out)['applied']); self.assertFalse(json.loads(out)['valid'])
        with patch('json_patch_check.cli.load_strict_json_file', return_value=({},[])): self.assertEqual(self.cli('--mode','merge-patch','--patch','x','--strict')[0],0)
    def test_cli_pointer_mode_inline_and_patch_file_verdicts(self):
        self.assertEqual(self.cli('--mode','pointer','--pointer','/a')[0],0)
        self.assertEqual(self.cli('--mode','pointer','--pointer','bad')[0],1)
        args = ('--mode','pointer','--pointer','','--target','samples/config_target.json','--expected','samples/config_target.json')
        self.assertEqual(self.cli(*args)[0],0)
        self.assertEqual(self.cli(*args[:-1],'samples/expected_config.json')[0],1)
        expected = ['catalog-api', 'search', 'staging', 'draft']
        real_load = __import__('json_patch_check.cli', fromlist=['load_strict_json_file']).load_strict_json_file
        def load(path, *args):
            return (expected, []) if path == 'expected-values' else real_load(path, *args)
        with patch('json_patch_check.cli.load_strict_json_file', side_effect=load):
            code, out, _ = self.cli('--mode','pointer','--patch','samples/rfc6901_pointers.json','--target','samples/config_target.json','--expected','expected-values','--json')
        self.assertEqual(code, 0); self.assertEqual(json.loads(out)['result'], expected); self.assertTrue(json.loads(out)['matched'])
    def test_cli_duplicate_key_in_patch_target_and_expected_exit_1(self):
        for args in [('--mode','json-patch','--patch','samples/failing_duplicate_key_patch.json'),('--mode','pointer','--pointer','','--target','samples/failing_duplicate_key_patch.json'),('--mode','pointer','--pointer','','--target','samples/config_target.json','--expected','samples/failing_duplicate_key_patch.json')]:
            code,out,_ = self.cli(*args); self.assertEqual(code,1); self.assertIn('duplicate_object_key',out)
    def test_cli_json_output_schema_and_both_module_entrypoints(self):
        args = ['--mode','pointer','--pointer','','--json']
        results = [subprocess.run([sys.executable,'-B','-m',module]+args, capture_output=True, text=True) for module in ['json_patch_check','json_patch_check.cli']]
        self.assertEqual((results[0].returncode,results[0].stdout),(results[1].returncode,results[1].stdout))
        self.assertEqual(set(json.loads(results[0].stdout)),{'mode','valid','applied','matched','strict','failed_op_index','findings','result'})
    def test_cli_unrecognized_op_member_default_vs_strict(self):
        with patch('json_patch_check.cli.load_strict_json_file', return_value=([{'op':'remove','path':'/x','extra':1}],[])):
            self.assertEqual(self.cli('--mode','json-patch','--patch','x')[0],0); self.assertEqual(self.cli('--mode','json-patch','--patch','x','--strict')[0],1)
    def test_bundled_samples_end_to_end(self):
        with open('samples/config_target.json', encoding='utf-8') as handle: target = json.load(handle)
        with open('samples/expected_config.json', encoding='utf-8') as handle: expected = json.load(handle)
        base = ('--target','samples/config_target.json','--json')
        code, out, _ = self.cli('--mode','json-patch','--patch','samples/valid_patch.json',*base,'--expected','samples/expected_config.json')
        report = json.loads(out); self.assertEqual(code,0); self.assertEqual(report['result'], expected); self.assertTrue(report['matched']); self.assertEqual(report['findings'], [])
        code, out, _ = self.cli('--mode','json-patch','--patch','samples/failing_atomic_patch.json',*base)
        report = json.loads(out); self.assertEqual(code,1); self.assertFalse(report['applied']); self.assertEqual(report['failed_op_index'],1); self.assertEqual(report['result'],target); self.assertEqual(report['findings'][0]['code'],'test_failed')
        code, out, _ = self.cli('--mode','json-patch','--patch','samples/failing_duplicate_key_patch.json','--json')
        report = json.loads(out); self.assertEqual(code,1); self.assertEqual(report['findings'][0]['code'],'duplicate_object_key'); self.assertEqual(report['findings'][0]['path'],'/0/op')
        merge = ('--mode','merge-patch','--patch','samples/merge_hazard_patch.json',*base)
        code, out, _ = self.cli(*merge)
        report = json.loads(out); self.assertEqual(code,0); self.assertEqual(report['result'], {'service':'catalog-api','replicas':3,'features':['search'],'labels':{'env/tier':'staging'}}); self.assertEqual([f['code'] for f in report['findings']], ['merge_array_replaced_whole','merge_null_deletes_key'])
        self.assertEqual(self.cli(*merge,'--strict')[0],1)
        code, out, _ = self.cli('--mode','pointer','--patch','samples/rfc6901_pointers.json',*base)
        self.assertEqual(code,0); self.assertEqual(json.loads(out)['result'],['catalog-api','search','staging','draft'])
        huge, _ = loads_strict_json('1e400')
        with patch('json_patch_check.cli.load_strict_json_file', return_value=(huge, [])):
            code, out, _ = self.cli('--mode','pointer','--pointer','','--target','x','--expected','x','--json')
        self.assertEqual(code, 0); self.assertIn('1E+400', out); self.assertNotIn('Infinity', out); self.assertTrue(json.loads(out)['matched'])
        for literal, wrong in [('1e-400', '0'), ('9007199254740993.0', '9007199254740992')]:
            values = {'target': loads_strict_json(literal), 'expected': loads_strict_json(wrong)}
            with patch('json_patch_check.cli.load_strict_json_file', side_effect=lambda path, *args: values[path]):
                code, out, _ = self.cli('--mode','pointer','--pointer','','--target','target','--expected','expected','--json')
            report = json.loads(out, parse_float=__import__('decimal').Decimal)
            self.assertEqual(code, 1); self.assertFalse(report['matched'])
            self.assertTrue(json_equal(report['result'], values['target'][0]))
    def test_decimal_exponent_out_of_range_raises_input_error_and_exits_2(self):
        for literal in ['1e9999999999999999999', '1e-9999999999999999999']:
            with self.assertRaises(InputError):
                loads_strict_json(literal)
            with patch('json_patch_check.cli.load_strict_json_file', side_effect=(lambda *a, **k: loads_strict_json(literal))):
                code, out, err = self.cli('--mode', 'pointer', '--pointer', '', '--target', 'x')
            self.assertEqual(code, 2)
            self.assertEqual(out, '')
            self.assertIn('error:', err)

if __name__ == '__main__': unittest.main()
