import pytest
from filelock import Timeout
from graph.lease import WriterLease
from graph.repository import Repository

@pytest.mark.integration
def test_real_database_writer_lease_blocks_second_writer():
    r=Repository();r.init();sid='fixture-lease'
    try:
        with WriterLease(r,sid) as lease:
            lease.renew()
            with pytest.raises(Timeout):
                with WriterLease(r,sid):pass
        with WriterLease(r,sid):pass
    finally:r.query('MATCH (l:WriterLock {source_id:$id}) DELETE l',id=sid);r.close()
