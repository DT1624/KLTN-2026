import sys,subprocess,hashlib,re
R='/home/tad/KLTN/vnu-trust/contracts-v2/'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
M={
'd1':('sources/vc_anchor.move','        status_list::revoke_batch_for_root(issuer, &indices, caller_addr, reason);\n','', 'vc_anchor_test'),
'd2':('sources/vc_anchor.move','        authority::assert_is_root(caller_addr);\n        status_list::assert_reason','        authority::assert_is_active_admin(caller_addr);\n        status_list::assert_reason','vc_anchor_test'),
'd3':('sources/authority.move','        assert_root(borrow_global<Authority>(@vnu), admin_addr);\n        assert_can_moderate_did(admin_addr, target_owner);\n        did_registry::admin_revoke_did','        assert_can_moderate_did(admin_addr, target_owner);\n        did_registry::admin_revoke_did','authority_test'),
'd4':('sources/authority.move','        assert!(configured_root != @0x0, errors::invalid_root_admin());\n','','authority_test'),
'd5':('sources/vc_anchor.move','            if (v == target) return true;','            if (v == target || true) return true;','batch_index_test'),
'd6':('sources/status_list.move','            if (can_apply(list, ACTION_REVOKE, index)) {\n                if (get_bit(&list.suspended','            if (get_bit(&list.used, index)) {\n                if (get_bit(&list.suspended','vc_anchor_test'),
}
k=sys.argv[1]; f,a,b,flt=M[k]; p=R+f
orig=open(p).read(); h0=sha(p)
assert orig.count(a)==1,(k,orig.count(a))
open(p,'w').write(orig.replace(a,b))
try:
    r=subprocess.run(['aptos','move','test','--skip-fetch-latest-git-deps','--filter',flt],cwd=R,capture_output=True,text=True)
    out=r.stdout+r.stderr
finally:
    open(p,'w').write(orig)
print(k,'exit',r.returncode,'sha_restored',sha(p)==h0)
open('/home/tad/KLTN/vnu-trust/.run/86-3/mut-%s.log'%k,'w').write(out)
print('\n'.join(l for l in out.splitlines() if re.search(r'\[ FAIL|Test result|error',l)))
