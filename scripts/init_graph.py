from graph.repository import Repository
if __name__=='__main__':
    r=Repository();r.init();r.close();print('Graph schema initialized')
