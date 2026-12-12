def effective_manifest(manifest):
    m=dict(manifest)
    versions={'nvd':'3','cvelist':'2','kev':'2','osv':'3','cwe':'3'}
    version=versions.get(m.get('kind'),str(m.get('parser_version','1')))
    m['parser_version']=version
    base=m['source_id']+'-'+m['content_sha256']
    m['snapshot_id']=base+('-parser'+version if version!='1' else '')
    if 'path' in m:m['path']=m['path'].replace('\\','/')
    return m
