from scripts.ubuntu_scope import classify

def test_current_standard_release():
    assert classify(['Ubuntu:24.04:LTS'],{'24.04'})['standard_supported']==['Ubuntu:24.04:LTS']

def test_historical_release_does_not_count_as_standard():
    r=classify(['Ubuntu:20.04:LTS'],{'24.04'})
    assert r['historical']==['Ubuntu:20.04:LTS'] and not r['standard_supported']

def test_pro_variant_never_implies_standard_support():
    r=classify(['Ubuntu:Pro:FIPS:24.04:LTS'],{'24.04'})
    assert r['subscription_only'] and not r['standard_supported']

def test_specialized_hardware_is_explicitly_unclassified():
    assert classify(['Ubuntu:Nvidia-BlueField:24.04:LTS'],{'24.04'})['unclassified']

def test_one_advisory_can_cover_standard_and_historical():
    r=classify(['Ubuntu:24.04:LTS','Ubuntu:16.04:LTS'],{'24.04'})
    assert r['standard_supported'] and r['historical']
