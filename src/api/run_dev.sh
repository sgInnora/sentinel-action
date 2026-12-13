#!/bin/bash

# Create necessary directories
mkdir -p ../data/uploads
mkdir -p ../data/analysis_results

# Run the FastAPI application with uvicorn
uvicorn main:app --reload --host 0.0.0.0 --port 8000
