# Knowledge Graph Test Data

This directory contains test data files for testing the knowledge graph batch import functionality. These files are used by the `test_batch_importer.py` test suite.

## Files Description

- **sample_entities.json**: Sample entity data in JSON format
- **sample_entities.jsonl**: Sample entity data in JSON Lines format
- **sample_entities.csv**: Sample entity data in CSV format
- **sample_relations.json**: Sample relation data in JSON format
- **sample_relations.jsonl**: Sample relation data in JSON Lines format
- **sample_graph.json**: Sample graph data (entities and relations) in JSON format

## Data Structure

### Entities

The entities in these files represent various types:

- `vulnerability`: Security vulnerabilities with CVE IDs and severity ratings
- `code_function`: Code functions with signatures and source file information
- `app_component`: Application components with type and package information
- `smart_contract`: Blockchain smart contracts with address and network information
- `mitigation`: Security mitigations with effectiveness and effort ratings

### Relations

The relations in these files represent connections between entities:

- `affects`: Indicates a vulnerability affects a component
- `exploits`: Indicates a malware exploits a vulnerability
- `mitigates`: Indicates a mitigation addresses a vulnerability
- `calls`: Indicates a function calls another function
- `depends_on`: Indicates a contract depends on another contract
- `part_of`: Indicates an entity is part of another entity
- `uses_permission`: Indicates a component uses a permission

## Usage

These test files are automatically used by the `knowledge_graph/tests/test_batch_importer.py` test suite. The test suite creates temporary copies of these files for testing and deletes them afterward.

To run the tests:

```bash
python -m unittest knowledge_graph/tests/test_batch_importer.py
```

## Creating Additional Test Data

When creating new test data files, maintain consistency with the existing schema and data structures. Make sure to include a variety of entity types and relation types to ensure comprehensive testing.
