from yaml import load as parse
decoder = parse

def read_document(document):
    return decoder(document)
