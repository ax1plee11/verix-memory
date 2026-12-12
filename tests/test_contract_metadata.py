from app.main import app

def test_openapi_declares_required_bearer_for_protected_routes():
    schema=app.openapi()
    assert schema['components']['securitySchemes']['BearerAuth']['scheme']=='bearer'
    assert schema['paths']['/api/v1/sources']['get']['security']==[{'BearerAuth':[]}]
    assert 'security' not in schema['paths']['/health/live']['get']

def test_openapi_distinguishes_privileged_roles():
    schema=app.openapi()
    assert schema['paths']['/api/v1/admin/sync']['post']['x-required-role']=='admin'
    assert schema['paths']['/api/v1/proposals']['post']['x-required-role']=='evidence'
