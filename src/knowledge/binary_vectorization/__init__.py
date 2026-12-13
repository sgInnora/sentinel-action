"""
Binary Vectorization Module
-------------------------

Module for converting binary files and their features into vector representations.
"""

from .feature_extractor import BinaryFeatureExtractor, FeatureType
from .models import BinaryFeature, BinaryFeatureSet
from .vectorizer import BinaryVectorizer, FeatureVector, VectorizationMethod


__all__ = [
    "BinaryFeatureExtractor",
    "FeatureType",
    "BinaryVectorizer",
    "VectorizationMethod",
    "BinaryFeature",
    "FeatureVector",
    "BinaryFeatureSet",
]
