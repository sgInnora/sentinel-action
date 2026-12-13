# Knowledge Graph Examples

This directory contains example scripts that demonstrate how to use the knowledge graph system. These examples show various features and use cases of the knowledge graph components.

## Available Examples

### Batch Import Example

The [batch_import_example.py](./batch_import_example.py) script demonstrates how to use the `BatchImporter` class to import large volumes of data into the knowledge graph. It covers:

- Importing entities from different file formats (JSON, JSONL, CSV)
- Importing relations with different processing modes
- Importing complete graphs (entities and relations)
- Streaming import for very large datasets
- Task management and progress tracking

To run this example:

```bash
python -m knowledge_graph.examples.batch_import_example
```

Note: This example uses mock database connections by default to avoid requiring a real database. In a production environment, you would configure real database connections.

## Prerequisites

Before running these examples, ensure you have:

1. Installed all required dependencies
2. Created the test data files by running the test suite at least once:

```bash
python -m unittest knowledge_graph.tests.test_batch_importer
```

## Using the Knowledge Graph in Your Application

The key components of the knowledge graph system are:

- `EntityModel`: Represents entities in the knowledge graph
- `RelationModel`: Represents relationships between entities
- `RelationManager`: Manages the storage and retrieval of relations
- `VectorStorageManager`: Manages vector embeddings for semantic search
- `GraphQuery`: Provides high-level query capabilities for the knowledge graph
- `BatchImporter`: Enables efficient batch importing of data

A typical usage pattern:

```python
from knowledge_graph.core.entity_model import EntityModel, EntityType
from knowledge_graph.core.relation_model import RelationModel, RelationType
from knowledge_graph.core.relation_manager import RelationManager
from knowledge_graph.core.batch_importer import BatchImporter
from knowledge_graph.core.vector_storage import VectorStorageManager
from knowledge_graph.core.graph_query import GraphQuery

# Initialize components
relation_manager = RelationManager()
vector_storage = VectorStorageManager()
graph_query = GraphQuery(relation_manager, vector_storage)

# Create and import data
importer = BatchImporter(relation_manager, vector_storage, graph_query)
importer.import_entities_from_file('entities.json')
importer.import_relations_from_file('relations.json')

# Query the knowledge graph
results = graph_query.search_entities(query="high severity vulnerability")
relations = graph_query.get_entity_relations(entity_id="entity-123")
```

See the individual example scripts for more detailed usage patterns.
