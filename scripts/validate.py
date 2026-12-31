import json, sys
import jsonschema

schema, document = (json.load(open(path)) for path in sys.argv[1:3])
jsonschema.validate(document, schema)
print(f"valid: {sys.argv[2]}")
