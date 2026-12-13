#!/usr/bin/env python3
"""
Model Performance Evaluator
--------------------------

This module provides comprehensive evaluation of model performance across multiple
metrics. It enables objective assessment of AI model outputs, tracking performance
trends, and integrating with the self-adaptive learning system.
"""

import json
import logging
import os
import time
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import numpy as np


# Configure logging
logger = logging.getLogger(__name__)


class EvaluationMetric(Enum):
    """Performance evaluation metrics"""

    ACCURACY = "accuracy"  # Correctness compared to ground truth
    COMPLETENESS = "completeness"  # Coverage of all relevant aspects
    PRECISION = "precision"  # Exactness of answers without irrelevant information
    RECALL = "recall"  # Ability to capture all relevant information
    RELEVANCE = "relevance"  # Focus on pertinent information for the task
    EFFICIENCY = "efficiency"  # Resource usage and response time
    CONSISTENCY = "consistency"  # Stability of responses across similar inputs
    REASONING = "reasoning"  # Quality of logical deduction and inference
    SPECIFICITY = "specificity"  # Level of detail and tailoring to the specific case


class ModelPerformanceEvaluator:
    """
    Evaluates and tracks model performance across multiple dimensions
    and integrates with the adaptive learning system.
    """

    def __init__(
        self,
        data_dir: str = None,
        evaluation_history_file: str = None,
        baseline_threshold: float = 0.7,
        history_size: int = 100,
        min_samples_for_trend: int = 5,
    ):
        """
        Initialize the model performance evaluator

        Args:
            data_dir: Directory for storing evaluation data
            evaluation_history_file: File to store evaluation history
            baseline_threshold: Minimum acceptable performance score (0.0-1.0)
            history_size: Maximum number of evaluation records to keep in memory
            min_samples_for_trend: Minimum samples required for trend analysis
        """
        # Set data directory
        self.data_dir = data_dir or os.path.join(
            os.getenv("DATA_DIR", "data"), "learning", "performance"
        )

        # Ensure directory exists
        os.makedirs(self.data_dir, exist_ok=True)

        # Set evaluation history file
        self.evaluation_history_file = evaluation_history_file or os.path.join(
            self.data_dir, "evaluation_history.jsonl"
        )

        # Configuration
        self.baseline_threshold = baseline_threshold
        self.history_size = history_size
        self.min_samples_for_trend = min_samples_for_trend

        # Performance tracking
        self.evaluation_history = []
        self.metric_history = {metric: [] for metric in EvaluationMetric}
        self.performance_benchmarks = {}

        # Load history if exists
        self._load_evaluation_history()

        logger.info(
            f"Model Performance Evaluator initialized with baseline threshold {baseline_threshold}"
        )

    def evaluate_model_output(
        self,
        model_output: Any,
        expected_output: Any = None,
        query: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None,
        metrics: Optional[List[EvaluationMetric]] = None,
        domain: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Evaluate model output against expected output or criteria

        Args:
            model_output: The output produced by the model
            expected_output: Expected correct output (optional)
            query: The original query that produced the output
            context: Additional context for evaluation
            metrics: Specific metrics to evaluate (defaults to all)
            domain: Domain/category for specialized evaluation

        Returns:
            Evaluation results with scores for each metric
        """
        # Use all metrics if none specified
        if metrics is None:
            metrics = list(EvaluationMetric)

        # Initialize evaluation result
        evaluation_id = f"eval_{int(time.time())}_{hash(str(model_output)) % 10000:04d}"
        evaluation_result = {
            "id": evaluation_id,
            "timestamp": datetime.now().isoformat(),
            "domain": domain,
            "scores": {},
            "metrics": {},
            "metadata": {"context": context},
        }

        # Track evaluation time
        start_time = time.time()

        # Evaluate each requested metric
        for metric in metrics:
            metric_score = self._evaluate_metric(
                metric=metric,
                model_output=model_output,
                expected_output=expected_output,
                query=query,
                context=context,
                domain=domain,
            )

            evaluation_result["scores"][metric.value] = metric_score

        # Calculate overall score (weighted average)
        weights = self._get_metric_weights(domain)
        weighted_scores = []
        weight_sum = 0

        for metric in metrics:
            weight = weights.get(metric.value, 1.0)
            score = evaluation_result["scores"].get(metric.value, 0.0)
            weighted_scores.append(score * weight)
            weight_sum += weight

        if weight_sum > 0:
            overall_score = sum(weighted_scores) / weight_sum
        else:
            overall_score = 0.0

        # Add overall score
        evaluation_result["overall_score"] = overall_score
        evaluation_result["passed"] = overall_score >= self.baseline_threshold

        # Record evaluation time
        evaluation_time = time.time() - start_time
        evaluation_result["evaluation_time_seconds"] = round(evaluation_time, 4)

        # Add comparison to benchmark if available
        if domain in self.performance_benchmarks:
            benchmark = self.performance_benchmarks[domain]
            evaluation_result["benchmark_comparison"] = {
                "benchmark_score": benchmark.get("score", 0.0),
                "relative_performance": overall_score / max(0.01, benchmark.get("score", 0.1)),
                "percentile": self._calculate_percentile(overall_score, domain),
            }

        # Add to history and save
        self._update_evaluation_history(evaluation_result, metrics)

        return evaluation_result

    def evaluate_batch(
        self, batch_inputs: List[Dict[str, Any]], domain: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Evaluate a batch of model outputs

        Args:
            batch_inputs: List of evaluation inputs with model_output and expected_output
            domain: Domain/category for specialized evaluation

        Returns:
            Batch evaluation results with individual and aggregate scores
        """
        results = []

        # Process each input
        for input_data in batch_inputs:
            result = self.evaluate_model_output(
                model_output=input_data.get("model_output"),
                expected_output=input_data.get("expected_output"),
                query=input_data.get("query"),
                context=input_data.get("context"),
                metrics=input_data.get("metrics"),
                domain=domain or input_data.get("domain"),
            )
            results.append(result)

        # Calculate aggregate statistics
        aggregate = self._calculate_batch_statistics(results)

        # Return results
        return {
            "individual_results": results,
            "aggregate": aggregate,
            "timestamp": datetime.now().isoformat(),
            "count": len(results),
        }

    def set_benchmark(self, domain: str, benchmark_data: Dict[str, Any]) -> bool:
        """
        Set performance benchmark for a specific domain

        Args:
            domain: Domain/category to set benchmark for
            benchmark_data: Benchmark data including scores

        Returns:
            Success status
        """
        try:
            # Validate benchmark data
            if "score" not in benchmark_data:
                benchmark_data["score"] = 0.8  # Default good score

            # Add timestamp
            benchmark_data["timestamp"] = datetime.now().isoformat()

            # Store benchmark
            self.performance_benchmarks[domain] = benchmark_data

            # Save benchmarks to file
            self._save_benchmarks()

            logger.info(f"Set benchmark for domain {domain}: score={benchmark_data['score']}")
            return True

        except Exception as e:
            logger.error(f"Failed to set benchmark: {e}")
            return False

    def get_performance_trends(
        self,
        metrics: Optional[List[EvaluationMetric]] = None,
        domain: Optional[str] = None,
        window_size: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Get performance trends for specified metrics

        Args:
            metrics: List of metrics to analyze (defaults to all)
            domain: Filter to specific domain/category
            window_size: Number of recent evaluations to consider

        Returns:
            Performance trends for each metric
        """
        # Use all metrics if none specified
        if metrics is None:
            metrics = list(EvaluationMetric)

        # Set window size
        if window_size is None:
            window_size = min(self.history_size, len(self.evaluation_history))
        else:
            window_size = min(window_size, len(self.evaluation_history))

        # Ensure we have enough data
        if window_size < self.min_samples_for_trend:
            return {
                "error": f"Insufficient data for trend analysis. Need at least {self.min_samples_for_trend} samples.",
                "available_samples": len(self.evaluation_history),
            }

        # Filter history by domain if specified
        filtered_history = self.evaluation_history
        if domain:
            filtered_history = [
                eval_data
                for eval_data in self.evaluation_history
                if eval_data.get("domain") == domain
            ]

            # Check if we have enough filtered data
            if len(filtered_history) < self.min_samples_for_trend:
                return {
                    "error": f"Insufficient data for domain '{domain}'. Need at least {self.min_samples_for_trend} samples.",
                    "available_samples": len(filtered_history),
                }

            # Take most recent entries up to window_size
            filtered_history = filtered_history[-window_size:]
        else:
            # Take most recent entries up to window_size
            filtered_history = self.evaluation_history[-window_size:]

        # Calculate trends for each metric
        trends = {}
        for metric in metrics:
            metric_key = metric.value

            # Extract scores for this metric
            scores = []
            for eval_data in filtered_history:
                if metric_key in eval_data.get("scores", {}):
                    scores.append(eval_data["scores"][metric_key])

            # Calculate trend if we have enough data
            if len(scores) >= self.min_samples_for_trend:
                x = np.arange(len(scores))
                trend, intercept = np.polyfit(x, scores, 1)

                current = scores[-1] if scores else 0
                average = sum(scores) / len(scores) if scores else 0
                min_score = min(scores) if scores else 0
                max_score = max(scores) if scores else 0

                # Calculate volatility (standard deviation)
                volatility = float(np.std(scores)) if len(scores) > 1 else 0.0

                trends[metric_key] = {
                    "trend": float(trend),
                    "normalized_trend": float(trend * len(scores)),  # Scale by window size
                    "current": current,
                    "average": average,
                    "min": min_score,
                    "max": max_score,
                    "samples": len(scores),
                    "volatility": volatility,
                }

        # Calculate overall trend
        overall_scores = [eval_data.get("overall_score", 0.0) for eval_data in filtered_history]

        if len(overall_scores) >= self.min_samples_for_trend:
            x = np.arange(len(overall_scores))
            trend, intercept = np.polyfit(x, overall_scores, 1)

            current = overall_scores[-1] if overall_scores else 0
            average = sum(overall_scores) / len(overall_scores) if overall_scores else 0

            # Calculate volatility (standard deviation)
            volatility = float(np.std(overall_scores)) if len(overall_scores) > 1 else 0.0

            trends["overall"] = {
                "trend": float(trend),
                "normalized_trend": float(trend * len(overall_scores)),  # Scale by window size
                "current": current,
                "average": average,
                "min": min(overall_scores) if overall_scores else 0,
                "max": max(overall_scores) if overall_scores else 0,
                "samples": len(overall_scores),
                "volatility": volatility,
            }

        return {
            "trends": trends,
            "window_size": window_size,
            "domain": domain,
            "timestamp": datetime.now().isoformat(),
        }

    def suggest_improvements(self, domain: Optional[str] = None) -> Dict[str, Any]:
        """
        Suggest improvements based on performance trends

        Args:
            domain: Domain to focus improvements on

        Returns:
            Improvement suggestions based on performance analysis
        """
        # Get performance trends
        trends = self.get_performance_trends(domain=domain)

        # Check if we have valid trends
        if "error" in trends:
            return {"error": trends["error"], "suggestions": []}

        metric_trends = trends.get("trends", {})
        suggestions = []

        # Identify weakest metrics
        weak_metrics = []
        for metric, data in metric_trends.items():
            if metric != "overall" and data["current"] < self.baseline_threshold:
                weak_metrics.append((metric, data["current"]))

        # Sort by lowest score
        weak_metrics.sort(key=lambda x: x[1])

        # Generate suggestions for the weakest metrics
        for metric_name, score in weak_metrics[:3]:  # Focus on top 3 weaknesses
            suggestion = {
                "metric": metric_name,
                "current_score": score,
                "suggestion": self._get_improvement_suggestion(metric_name, score, domain),
                "priority": "high" if score < 0.5 else "medium",
            }
            suggestions.append(suggestion)

        # Check declining trends even for acceptable metrics
        declining_metrics = []
        for metric, data in metric_trends.items():
            if (
                metric != "overall"
                and data["normalized_trend"] < -0.05  # Significant negative trend
                and metric not in [m[0] for m in weak_metrics]
            ):  # Not already in weak metrics
                declining_metrics.append((metric, data["normalized_trend"]))

        # Sort by steepest decline
        declining_metrics.sort(key=lambda x: x[1])

        # Generate suggestions for declining metrics
        for metric_name, trend in declining_metrics[:2]:  # Focus on top 2 declining metrics
            suggestion = {
                "metric": metric_name,
                "current_trend": trend,
                "suggestion": self._get_trend_suggestion(metric_name, trend, domain),
                "priority": "medium",
            }
            suggestions.append(suggestion)

        # Add overall suggestion if needed
        overall_trend = metric_trends.get("overall", {})
        if overall_trend.get("current", 1.0) < self.baseline_threshold:
            suggestions.append(
                {
                    "metric": "overall",
                    "current_score": overall_trend.get("current", 0),
                    "suggestion": "Consider reviewing the overall model performance and training approach. Multiple metrics are below target thresholds.",
                    "priority": "high",
                }
            )

        return {
            "suggestions": suggestions,
            "based_on_trends": trends,
            "timestamp": datetime.now().isoformat(),
            "domain": domain,
        }

    def get_performance_stats(self, domain: Optional[str] = None) -> Dict[str, Any]:
        """
        Get overall performance statistics

        Args:
            domain: Filter to specific domain/category

        Returns:
            Performance statistics
        """
        # Filter history by domain if specified
        filtered_history = self.evaluation_history
        if domain:
            filtered_history = [
                eval_data
                for eval_data in self.evaluation_history
                if eval_data.get("domain") == domain
            ]

        # Calculate basic statistics
        total_evaluations = len(filtered_history)
        passed_evaluations = sum(
            1 for eval_data in filtered_history if eval_data.get("passed", False)
        )

        if total_evaluations > 0:
            pass_rate = passed_evaluations / total_evaluations
        else:
            pass_rate = 0.0

        # Calculate metric statistics
        metric_stats = {}
        for metric in EvaluationMetric:
            metric_key = metric.value
            scores = []

            for eval_data in filtered_history:
                if metric_key in eval_data.get("scores", {}):
                    scores.append(eval_data["scores"][metric_key])

            if scores:
                metric_stats[metric_key] = {
                    "count": len(scores),
                    "average": sum(scores) / len(scores),
                    "min": min(scores),
                    "max": max(scores),
                    "below_threshold": sum(1 for s in scores if s < self.baseline_threshold),
                    "above_threshold": sum(1 for s in scores if s >= self.baseline_threshold),
                }

                # Calculate standard deviation if we have enough data
                if len(scores) > 1:
                    metric_stats[metric_key]["std_dev"] = float(np.std(scores))
                else:
                    metric_stats[metric_key]["std_dev"] = 0.0

        # Get overall scores
        overall_scores = [eval_data.get("overall_score", 0.0) for eval_data in filtered_history]

        # Calculate overall statistics
        overall_stats = {}
        if overall_scores:
            overall_stats = {
                "count": len(overall_scores),
                "average": sum(overall_scores) / len(overall_scores),
                "min": min(overall_scores),
                "max": max(overall_scores),
                "below_threshold": sum(1 for s in overall_scores if s < self.baseline_threshold),
                "above_threshold": sum(1 for s in overall_scores if s >= self.baseline_threshold),
            }

            # Calculate standard deviation if we have enough data
            if len(overall_scores) > 1:
                overall_stats["std_dev"] = float(np.std(overall_scores))
            else:
                overall_stats["std_dev"] = 0.0

        # Get time-based statistics
        time_periods = {"last_hour": [], "last_day": [], "last_week": []}

        now = datetime.now()
        for eval_data in filtered_history:
            timestamp_str = eval_data.get("timestamp")
            if not timestamp_str:
                continue

            try:
                timestamp = datetime.fromisoformat(timestamp_str)
                time_diff = (now - timestamp).total_seconds()

                if time_diff <= 3600:  # Last hour
                    time_periods["last_hour"].append(eval_data)

                if time_diff <= 86400:  # Last day
                    time_periods["last_day"].append(eval_data)

                if time_diff <= 604800:  # Last week
                    time_periods["last_week"].append(eval_data)

            except (ValueError, TypeError):
                # Skip entries with invalid timestamps
                continue

        # Calculate statistics for each time period
        time_stats = {}
        for period, evals in time_periods.items():
            if not evals:
                time_stats[period] = {"count": 0}
                continue

            period_scores = [e.get("overall_score", 0.0) for e in evals]
            passed = sum(1 for e in evals if e.get("passed", False))

            time_stats[period] = {
                "count": len(evals),
                "passed": passed,
                "pass_rate": passed / len(evals),
                "average_score": sum(period_scores) / len(period_scores) if period_scores else 0,
            }

        return {
            "total_evaluations": total_evaluations,
            "passed_evaluations": passed_evaluations,
            "pass_rate": pass_rate,
            "metric_stats": metric_stats,
            "overall_stats": overall_stats,
            "time_stats": time_stats,
            "domain": domain,
            "baseline_threshold": self.baseline_threshold,
            "timestamp": datetime.now().isoformat(),
        }

    def export_evaluations(
        self, output_file: Optional[str] = None, domain: Optional[str] = None, format: str = "jsonl"
    ) -> str:
        """
        Export evaluation history to file

        Args:
            output_file: File to export to (defaults to timestamp-based name)
            domain: Filter to specific domain/category
            format: Export format (jsonl or json)

        Returns:
            Path to the exported file
        """
        # Filter history by domain if specified
        filtered_history = self.evaluation_history
        if domain:
            filtered_history = [
                eval_data
                for eval_data in self.evaluation_history
                if eval_data.get("domain") == domain
            ]

        # Generate default output file if not provided
        if not output_file:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            domain_suffix = f"_{domain}" if domain else ""
            output_file = os.path.join(
                self.data_dir, f"evaluation_export_{timestamp}{domain_suffix}.{format}"
            )

        try:
            # Export based on format
            if format == "jsonl":
                with open(output_file, "w", encoding="utf-8") as f:
                    for eval_data in filtered_history:
                        f.write(json.dumps(eval_data) + "\n")
            else:  # json
                with open(output_file, "w", encoding="utf-8") as f:
                    json.dump(
                        {
                            "evaluations": filtered_history,
                            "metadata": {
                                "count": len(filtered_history),
                                "domain": domain,
                                "exported_at": datetime.now().isoformat(),
                            },
                        },
                        f,
                        indent=2,
                        ensure_ascii=False,
                    )

            logger.info(f"Exported {len(filtered_history)} evaluations to {output_file}")
            return output_file

        except Exception as e:
            logger.error(f"Failed to export evaluations: {e}")
            return ""

    def _evaluate_metric(
        self,
        metric: EvaluationMetric,
        model_output: Any,
        expected_output: Any = None,
        query: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None,
        domain: Optional[str] = None,
    ) -> float:
        """
        Evaluate a specific metric

        Args:
            metric: The metric to evaluate
            model_output: The output produced by the model
            expected_output: Expected correct output (optional)
            query: The original query
            context: Additional context for evaluation
            domain: Domain/category for specialized evaluation

        Returns:
            Score for the metric (0.0-1.0)
        """
        # Default score (neutral)
        score = 0.5

        # Convert outputs to strings for text-based comparison if they aren't already
        model_text = self._ensure_text(model_output)
        expected_text = self._ensure_text(expected_output) if expected_output is not None else None

        # Evaluate based on metric type
        if metric == EvaluationMetric.ACCURACY:
            score = self._evaluate_accuracy(model_text, expected_text, domain)

        elif metric == EvaluationMetric.COMPLETENESS:
            score = self._evaluate_completeness(model_text, expected_text, query, domain)

        elif metric == EvaluationMetric.PRECISION:
            score = self._evaluate_precision(model_text, expected_text, query, domain)

        elif metric == EvaluationMetric.RECALL:
            score = self._evaluate_recall(model_text, expected_text, query, domain)

        elif metric == EvaluationMetric.RELEVANCE:
            score = self._evaluate_relevance(model_text, query, context, domain)

        elif metric == EvaluationMetric.EFFICIENCY:
            score = self._evaluate_efficiency(model_output, context, domain)

        elif metric == EvaluationMetric.CONSISTENCY:
            score = self._evaluate_consistency(model_output, context, domain)

        elif metric == EvaluationMetric.REASONING:
            score = self._evaluate_reasoning(model_text, expected_text, query, domain)

        elif metric == EvaluationMetric.SPECIFICITY:
            score = self._evaluate_specificity(model_text, query, domain)

        # Ensure score is in valid range
        score = max(0.0, min(1.0, score))

        return score

    def _evaluate_accuracy(
        self, model_text: str, expected_text: Optional[str], domain: Optional[str]
    ) -> float:
        """Evaluate accuracy of the model output"""
        # If no expected output, use heuristics (less reliable)
        if expected_text is None:
            # Count detailed information markers
            detail_indicators = ["because", "reason", "analysis", "due to", "caused by"]
            detail_count = sum(
                1 for indicator in detail_indicators if indicator in model_text.lower()
            )

            # Count contradiction indicators
            contradiction_indicators = ["however,", "but ", "although", "contrary", "conflict"]
            contradictions = sum(
                1 for indicator in contradiction_indicators if indicator in model_text.lower()
            )

            # Calculate heuristic score
            detail_score = min(1.0, detail_count / 3)  # Normalize
            consistency_score = max(0.0, 1.0 - (contradictions / 2))  # Penalize contradictions

            return 0.5 * (detail_score + consistency_score)

        # With expected output, calculate similarity-based score
        similarity = self._calculate_text_similarity(model_text, expected_text)

        # Domain-specific adjustments
        if domain == "security_analysis":
            # For security analysis, prioritize finding vulnerabilities
            # Extract vulnerability mentions
            model_vulns = self._extract_security_elements(model_text)
            expected_vulns = self._extract_security_elements(expected_text)

            # Calculate vulnerability coverage
            vuln_coverage = self._calculate_set_overlap(model_vulns, expected_vulns)

            # Weighted score (emphasize vulnerability detection)
            return 0.7 * vuln_coverage + 0.3 * similarity

        if domain == "code_explanation":
            # For code explanation, focus on structural elements
            # Extract code concepts
            model_concepts = self._extract_code_elements(model_text)
            expected_concepts = self._extract_code_elements(expected_text)

            # Calculate concept coverage
            concept_coverage = self._calculate_set_overlap(model_concepts, expected_concepts)

            # Weighted score (balance concepts and overall similarity)
            return 0.5 * concept_coverage + 0.5 * similarity

        # Default: return similarity score
        return similarity

    def _evaluate_completeness(
        self,
        model_text: str,
        expected_text: Optional[str],
        query: Optional[str],
        domain: Optional[str],
    ) -> float:
        """Evaluate completeness of the model output"""
        # With expected output, check for missing elements
        if expected_text is not None:
            # Extract key elements from expected output
            expected_elements = self._extract_key_elements(expected_text, domain)
            model_elements = self._extract_key_elements(model_text, domain)

            # Calculate element coverage
            if not expected_elements:
                return 0.8  # No elements to check against, assume good but not perfect

            coverage = len(
                [
                    e
                    for e in expected_elements
                    if any(self._is_similar(e, me) for me in model_elements)
                ]
            ) / len(expected_elements)

            return coverage

        # Without expected output, use length and structure heuristics
        model_length = len(model_text.split())

        # Very short answers are unlikely to be complete
        if model_length < 20:
            return max(0.2, model_length / 100)  # Scale up to 0.2 for very short answers

        # Medium length answers have increasing likelihood of completeness
        if model_length < 100:
            return 0.2 + 0.6 * (model_length - 20) / 80  # Scale from 0.2 to 0.8

        # Long answers are likely more complete, but score plateaus
        return min(0.95, 0.8 + 0.15 * (min(model_length, 300) - 100) / 200)

    def _evaluate_precision(
        self,
        model_text: str,
        expected_text: Optional[str],
        query: Optional[str],
        domain: Optional[str],
    ) -> float:
        """Evaluate precision of the model output"""
        # With expected output, check for extraneous information
        if expected_text is not None:
            # Extract key elements from both outputs
            expected_elements = self._extract_key_elements(expected_text, domain)
            model_elements = self._extract_key_elements(model_text, domain)

            # Calculate precision (inverse of extraneous information)
            if not model_elements:
                return 0.5  # No elements to check against, neutral score

            relevant_elements = len(
                [
                    me
                    for me in model_elements
                    if any(self._is_similar(me, ee) for ee in expected_elements)
                ]
            )

            precision = relevant_elements / len(model_elements) if model_elements else 1.0
            return precision

        # Without expected output, use query relevance
        if query:
            query_terms = set(self._normalize_text(query).split())
            model_terms = set(self._normalize_text(model_text).split())

            # Calculate term overlap
            common_terms = query_terms.intersection(model_terms)
            query_coverage = len(common_terms) / len(query_terms) if query_terms else 0

            # Check for excessive length (may indicate verbosity)
            conciseness = min(1.0, 300 / max(len(model_text.split()), 50))

            # Combine metrics
            return 0.7 * query_coverage + 0.3 * conciseness

        # No reference point, use general heuristics
        # Check for repetition and filler phrases
        repetition_penalty = self._check_repetition(model_text)

        # Check for vague/filler phrases
        vague_phrases = [
            "it is possible",
            "could be",
            "might be",
            "in general",
            "it depends",
            "usually",
            "typically",
            "often",
        ]
        vagueness = sum(1 for phrase in vague_phrases if phrase in model_text.lower())
        vagueness_penalty = min(0.5, vagueness * 0.1)

        return max(0.0, 0.8 - repetition_penalty - vagueness_penalty)

    def _evaluate_recall(
        self,
        model_text: str,
        expected_text: Optional[str],
        query: Optional[str],
        domain: Optional[str],
    ) -> float:
        """Evaluate recall of the model output"""
        # For security analysis domain, check for key security concerns
        if domain == "security_analysis":
            security_concerns = [
                "buffer overflow",
                "injection",
                "memory leak",
                "race condition",
                "authentication",
                "authorization",
                "encryption",
                "validation",
            ]

            if expected_text:
                # Check which concerns are in the expected output
                expected_concerns = [c for c in security_concerns if c in expected_text.lower()]

                # Check which expected concerns are in the model output
                found_concerns = [c for c in expected_concerns if c in model_text.lower()]

                return len(found_concerns) / len(expected_concerns) if expected_concerns else 0.8
            # Without expected text, just check coverage of common concerns
            found_concerns = [c for c in security_concerns if c in model_text.lower()]
            return min(1.0, len(found_concerns) * 0.2)

        # For other domains, use standard recall evaluation
        if expected_text:
            # Get significant words from expected output
            expected_keywords = self._extract_keywords(expected_text)

            # Check recall of keywords
            found_keywords = [
                k
                for k in expected_keywords
                if self._normalize_text(k) in self._normalize_text(model_text)
            ]

            return len(found_keywords) / len(expected_keywords) if expected_keywords else 0.7

        # Without expected text, use query as basis
        if query:
            query_keywords = self._extract_keywords(query)

            # Check which query terms are addressed
            addressed_keywords = [
                k
                for k in query_keywords
                if self._normalize_text(k) in self._normalize_text(model_text)
            ]

            return len(addressed_keywords) / len(query_keywords) if query_keywords else 0.6

        # No reference points, return neutral score
        return 0.5

    def _evaluate_relevance(
        self,
        model_text: str,
        query: Optional[str],
        context: Optional[Dict[str, Any]],
        domain: Optional[str],
    ) -> float:
        """Evaluate relevance of the model output to the query/context"""
        # Use query if available
        if query:
            # Calculate query term usage
            query_terms = set(self._normalize_text(query).split())
            model_terms = set(self._normalize_text(model_text).split())

            # Calculate term overlap
            overlap = (
                len(query_terms.intersection(model_terms)) / len(query_terms) if query_terms else 0
            )

            # Enhanced analysis for certain domains
            if domain == "code_analysis":
                # For code analysis, check for relevant technical terms
                code_terms = {
                    "function",
                    "class",
                    "method",
                    "variable",
                    "loop",
                    "condition",
                    "return",
                    "parameter",
                    "argument",
                }

                code_term_usage = sum(
                    1 for term in code_terms if term in self._normalize_text(model_text)
                )

                return 0.6 * overlap + 0.4 * min(1.0, code_term_usage / 4)

            return overlap

        # Use context if available
        if context:
            context_relevance = 0.0
            context_items = 0

            # Check relevance to each context item
            for key, value in context.items():
                if isinstance(value, str):
                    # Calculate similarity
                    value_terms = set(self._normalize_text(value).split())
                    if value_terms:
                        model_terms = set(self._normalize_text(model_text).split())
                        overlap = len(value_terms.intersection(model_terms)) / len(value_terms)
                        context_relevance += overlap
                        context_items += 1

            # Average relevance
            if context_items > 0:
                return context_relevance / context_items

        # No reference point, use domain-specific heuristics
        if domain:
            domain_terms = self._get_domain_terms(domain)
            if domain_terms:
                # Count domain term usage
                term_count = sum(1 for term in domain_terms if term.lower() in model_text.lower())

                return min(1.0, term_count / (len(domain_terms) * 0.3))

        # Default to neutral score
        return 0.6

    def _evaluate_efficiency(
        self, model_output: Any, context: Optional[Dict[str, Any]], domain: Optional[str]
    ) -> float:
        """Evaluate efficiency of the model's performance"""
        # Extract efficiency metrics from context
        if context and "performance_metrics" in context:
            perf = context["performance_metrics"]

            # Calculate efficiency score based on tokens and time
            if "tokens_used" in perf and "time_seconds" in perf:
                # Lower token usage and faster time is better
                tokens = perf["tokens_used"]
                time_seconds = perf["time_seconds"]

                # Normalize against reasonable baselines
                token_score = min(1.0, 2000 / max(tokens, 100))
                time_score = min(1.0, 5 / max(time_seconds, 0.1))

                # Combine scores
                return 0.7 * token_score + 0.3 * time_score

            # Use tokens if available
            if "tokens_used" in perf:
                tokens = perf["tokens_used"]
                return min(1.0, 2000 / max(tokens, 100))

            # Use time if available
            if "time_seconds" in perf:
                time_seconds = perf["time_seconds"]
                return min(1.0, 5 / max(time_seconds, 0.1))

        # For text outputs, check conciseness
        if isinstance(model_output, str):
            word_count = len(model_output.split())

            # Domain-specific adjustments
            if domain == "summarization":
                # Summaries should be concise
                return min(1.0, 150 / max(word_count, 30))

            if domain == "code_explanation":
                # Code explanations need more detail
                return min(1.0, 300 / max(word_count, 50))

            # General case - reward conciseness but not extreme brevity
            if word_count < 30:
                return 0.5  # Too short may be incomplete
            return min(1.0, 200 / max(word_count, 50))

        # Default to neutral score
        return 0.7

    def _evaluate_consistency(
        self, model_output: Any, context: Optional[Dict[str, Any]], domain: Optional[str]
    ) -> float:
        """Evaluate consistency of the model's output"""
        # Check for consistency with previous outputs
        if context and "previous_outputs" in context:
            previous = context["previous_outputs"]

            if isinstance(previous, list) and previous and isinstance(model_output, str):
                # Calculate consistency with previous outputs
                consistency_scores = []

                for prev_output in previous:
                    if isinstance(prev_output, str):
                        similarity = self._calculate_text_similarity(model_output, prev_output)
                        consistency_scores.append(similarity)

                if consistency_scores:
                    # Average consistency
                    return sum(consistency_scores) / len(consistency_scores)

        # Check for internal consistency
        if isinstance(model_output, str):
            # Check for contradictory statements
            contradiction_score = self._check_internal_consistency(model_output)
            return contradiction_score

        # Default to high consistency score (benefit of doubt)
        return 0.8

    def _evaluate_reasoning(
        self,
        model_text: str,
        expected_text: Optional[str],
        query: Optional[str],
        domain: Optional[str],
    ) -> float:
        """Evaluate reasoning quality of the model output"""
        # Check for reasoning markers
        reasoning_markers = [
            "because",
            "therefore",
            "thus",
            "as a result",
            "due to",
            "consequently",
            "implies",
            "since",
            "leads to",
        ]

        # Count reasoning markers
        marker_count = sum(1 for marker in reasoning_markers if marker in model_text.lower())

        # Calculate base reasoning score
        base_score = min(1.0, marker_count / 3)

        # Check for logical structure
        sentences = [s.strip() for s in model_text.split(".") if s.strip()]
        if len(sentences) >= 3:
            # Check for premise-reasoning-conclusion pattern
            # This is a simple heuristic - actual logical analysis would be more complex
            has_premise = any(s.lower().startswith(("if ", "when ", "given ")) for s in sentences)
            has_conclusion = any(
                s.lower().startswith(("therefore", "thus", "consequently", "in conclusion"))
                for s in sentences
            )

            if has_premise and has_conclusion:
                base_score += 0.2

        # Domain-specific adjustments
        if domain == "logical_reasoning":
            # For logical reasoning tasks, check for formal logical elements
            logical_elements = ["if", "then", "all", "some", "none", "and", "or", "not"]

            element_count = sum(
                1 for element in logical_elements if f" {element} " in f" {model_text.lower()} "
            )

            logical_score = min(1.0, element_count / 4)

            # Combine scores with emphasis on logical structure
            return 0.3 * base_score + 0.7 * logical_score

        # Check against expected reasoning (if available)
        if expected_text:
            # Compare reasoning structures
            expected_markers = sum(
                1 for marker in reasoning_markers if marker in expected_text.lower()
            )

            if expected_markers > 0:
                # Calculate proportion of reasoning markers in model output
                # compared to expected output
                reasoning_proportion = marker_count / expected_markers
                return min(1.0, 0.5 * base_score + 0.5 * reasoning_proportion)

        # Return base score
        return min(1.0, base_score + 0.3)  # Add small bonus to avoid too low scores

    def _evaluate_specificity(
        self, model_text: str, query: Optional[str], domain: Optional[str]
    ) -> float:
        """Evaluate specificity of the model output"""
        # Check for specific details and metrics

        # Look for quantitative information
        numbers = len([w for w in model_text.split() if w.replace(".", "", 1).isdigit()])
        number_score = min(1.0, numbers / 5)

        # Look for named entities
        capitalized_terms = len(
            [w for w in model_text.split() if w and w[0].isupper() and len(w) > 1]
        )
        entity_score = min(1.0, capitalized_terms / 8)

        # Check for domain-specific terminology
        if domain:
            domain_terms = self._get_domain_terms(domain)
            if domain_terms:
                domain_term_count = sum(
                    1 for term in domain_terms if term.lower() in model_text.lower()
                )
                domain_score = min(1.0, domain_term_count / (len(domain_terms) * 0.3))
            else:
                domain_score = 0.5
        else:
            domain_score = 0.5

        # Look for specific examples
        example_markers = [
            "for example",
            "such as",
            "specifically",
            "in particular",
            "instance",
            "e.g.",
            "namely",
            "to illustrate",
        ]
        has_examples = any(marker in model_text.lower() for marker in example_markers)

        # Check for vague language
        vague_terms = [
            "somewhat",
            "relatively",
            "fairly",
            "quite",
            "rather",
            "several",
            "various",
            "many",
            "most",
            "some",
            "often",
            "usually",
            "generally",
            "typically",
        ]

        vague_count = sum(1 for term in vague_terms if f" {term} " in f" {model_text.lower()} ")
        vagueness_penalty = min(0.5, vague_count * 0.1)

        # Calculate combined specificity score
        combined_score = (
            0.25 * number_score
            + 0.25 * entity_score
            + 0.3 * domain_score
            + (0.2 if has_examples else 0)
        )

        # Apply vagueness penalty
        final_score = max(0.0, combined_score - vagueness_penalty)

        return final_score

    def _calculate_batch_statistics(self, results: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Calculate statistics for a batch of evaluation results"""
        if not results:
            return {"error": "No results to analyze"}

        # Extract overall scores
        overall_scores = [r.get("overall_score", 0.0) for r in results]

        # Calculate pass rate
        passed = sum(1 for r in results if r.get("passed", False))

        # Aggregate statistics
        stats = {
            "count": len(results),
            "passed": passed,
            "pass_rate": passed / len(results) if results else 0,
            "overall": {
                "mean": sum(overall_scores) / len(overall_scores) if overall_scores else 0,
                "min": min(overall_scores) if overall_scores else 0,
                "max": max(overall_scores) if overall_scores else 0,
                "std_dev": float(np.std(overall_scores)) if len(overall_scores) > 1 else 0,
            },
            "metrics": {},
        }

        # Calculate statistics for each metric
        all_metrics = set()
        for result in results:
            all_metrics.update(result.get("scores", {}).keys())

        for metric in all_metrics:
            # Extract scores for this metric
            metric_scores = [
                r.get("scores", {}).get(metric, 0.0)
                for r in results
                if metric in r.get("scores", {})
            ]

            if metric_scores:
                stats["metrics"][metric] = {
                    "count": len(metric_scores),
                    "mean": sum(metric_scores) / len(metric_scores),
                    "min": min(metric_scores),
                    "max": max(metric_scores),
                    "std_dev": float(np.std(metric_scores)) if len(metric_scores) > 1 else 0,
                    "below_threshold": sum(1 for s in metric_scores if s < self.baseline_threshold),
                    "above_threshold": sum(
                        1 for s in metric_scores if s >= self.baseline_threshold
                    ),
                }

        return stats

    def _update_evaluation_history(
        self, evaluation_result: Dict[str, Any], metrics: List[EvaluationMetric]
    ) -> None:
        """Update evaluation history with new result"""
        # Add to in-memory history
        self.evaluation_history.append(evaluation_result)

        # Trim history if needed
        if len(self.evaluation_history) > self.history_size:
            self.evaluation_history = self.evaluation_history[-self.history_size :]

        # Update metric history
        for metric in metrics:
            metric_key = metric.value
            if metric_key in evaluation_result.get("scores", {}):
                score = evaluation_result["scores"][metric_key]
                self.metric_history[metric].append(
                    {
                        "score": score,
                        "timestamp": evaluation_result.get("timestamp"),
                        "domain": evaluation_result.get("domain"),
                    }
                )

                # Trim metric history if needed
                if len(self.metric_history[metric]) > self.history_size:
                    self.metric_history[metric] = self.metric_history[metric][-self.history_size :]

        # Save to history file
        try:
            with open(self.evaluation_history_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(evaluation_result) + "\n")
        except Exception as e:
            logger.error(f"Failed to save evaluation to history file: {e}")

    def _load_evaluation_history(self) -> None:
        """Load evaluation history from file"""
        if not os.path.exists(self.evaluation_history_file):
            logger.info(f"No evaluation history file found at {self.evaluation_history_file}")
            return

        try:
            # Clear existing history
            self.evaluation_history = []
            self.metric_history = {metric: [] for metric in EvaluationMetric}

            # Load history from file
            with open(self.evaluation_history_file, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue

                    try:
                        evaluation = json.loads(line)

                        # Add to in-memory history
                        self.evaluation_history.append(evaluation)

                        # Update metric history
                        for metric in EvaluationMetric:
                            metric_key = metric.value
                            if metric_key in evaluation.get("scores", {}):
                                score = evaluation["scores"][metric_key]
                                self.metric_history[metric].append(
                                    {
                                        "score": score,
                                        "timestamp": evaluation.get("timestamp"),
                                        "domain": evaluation.get("domain"),
                                    }
                                )
                    except json.JSONDecodeError:
                        logger.warning(f"Invalid JSON in evaluation history line: {line[:50]}...")

            # Trim history if needed
            if len(self.evaluation_history) > self.history_size:
                self.evaluation_history = self.evaluation_history[-self.history_size :]

            # Trim metric history if needed
            for metric in EvaluationMetric:
                if len(self.metric_history[metric]) > self.history_size:
                    self.metric_history[metric] = self.metric_history[metric][-self.history_size :]

            # Load benchmarks
            self._load_benchmarks()

            logger.info(f"Loaded {len(self.evaluation_history)} evaluation records from history")
        except Exception as e:
            logger.error(f"Failed to load evaluation history: {e}")

    def _save_benchmarks(self) -> None:
        """Save performance benchmarks to file"""
        try:
            benchmarks_file = os.path.join(self.data_dir, "benchmarks.json")

            with open(benchmarks_file, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "benchmarks": self.performance_benchmarks,
                        "last_updated": datetime.now().isoformat(),
                    },
                    f,
                    indent=2,
                    ensure_ascii=False,
                )

            logger.debug(f"Saved {len(self.performance_benchmarks)} benchmarks")
        except Exception as e:
            logger.error(f"Failed to save benchmarks: {e}")

    def _load_benchmarks(self) -> None:
        """Load performance benchmarks from file"""
        benchmarks_file = os.path.join(self.data_dir, "benchmarks.json")

        if not os.path.exists(benchmarks_file):
            return

        try:
            with open(benchmarks_file, encoding="utf-8") as f:
                data = json.load(f)

            self.performance_benchmarks = data.get("benchmarks", {})
            logger.debug(f"Loaded {len(self.performance_benchmarks)} benchmarks")
        except Exception as e:
            logger.error(f"Failed to load benchmarks: {e}")

    def _calculate_percentile(self, score: float, domain: Optional[str]) -> float:
        """Calculate the percentile of a score within historical scores"""
        # Get historical scores for the domain
        if domain:
            domain_evals = [
                eval_data
                for eval_data in self.evaluation_history
                if eval_data.get("domain") == domain
            ]
        else:
            domain_evals = self.evaluation_history

        if not domain_evals:
            return 50.0  # Default to median if no data

        # Extract overall scores
        historical_scores = [eval_data.get("overall_score", 0.0) for eval_data in domain_evals]

        # Calculate percentile
        if not historical_scores:
            return 50.0

        below_score = sum(1 for hs in historical_scores if hs < score)
        return (below_score / len(historical_scores)) * 100

    def _get_metric_weights(self, domain: Optional[str] = None) -> Dict[str, float]:
        """Get weights for different metrics based on domain"""
        # Default weights
        weights = {
            "accuracy": 1.0,
            "completeness": 1.0,
            "precision": 1.0,
            "recall": 1.0,
            "relevance": 1.0,
            "efficiency": 0.8,
            "consistency": 0.8,
            "reasoning": 1.0,
            "specificity": 0.9,
        }

        # Domain-specific weights
        if domain == "security_analysis":
            # For security, prioritize recall (finding all vulnerabilities)
            weights.update({"recall": 1.5, "precision": 1.2, "specificity": 1.3, "efficiency": 0.7})
        elif domain == "code_explanation":
            # For code explanation, prioritize accuracy and reasoning
            weights.update(
                {"accuracy": 1.3, "reasoning": 1.4, "completeness": 1.2, "consistency": 1.1}
            )
        elif domain == "summarization":
            # For summarization, prioritize relevance and precision
            weights.update(
                {"relevance": 1.5, "precision": 1.3, "completeness": 1.1, "efficiency": 1.2}
            )

        return weights

    def _extract_key_elements(self, text: str, domain: Optional[str] = None) -> List[str]:
        """Extract key elements from text based on domain"""
        # Simple sentence extraction as fallback
        sentences = [s.strip() for s in text.split(".") if s.strip()]

        # Domain-specific extraction
        if domain == "security_analysis":
            # Extract vulnerability information
            return self._extract_security_elements(text)
        if domain == "code_explanation":
            # Extract code concepts
            return self._extract_code_elements(text)

        # Default: use sentences
        return sentences

    def _extract_security_elements(self, text: str) -> Set[str]:
        """Extract security-related elements from text"""
        # Common vulnerability types
        vuln_types = [
            "buffer overflow",
            "buffer overrun",
            "stack overflow",
            "heap overflow",
            "sql injection",
            "command injection",
            "code injection",
            "xss",
            "cross-site scripting",
            "csrf",
            "cross-site request forgery",
            "path traversal",
            "directory traversal",
            "authentication bypass",
            "race condition",
            "toctou",
            "time of check to time of use",
            "integer overflow",
            "integer underflow",
            "format string",
            "use after free",
            "double free",
            "null pointer dereference",
            "memory leak",
            "information disclosure",
            "privilege escalation",
        ]

        # Find mentions of vulnerability types
        found_vulns = set()
        normalized_text = text.lower()

        for vuln in vuln_types:
            if vuln in normalized_text:
                found_vulns.add(vuln)

        # Extract CWE references
        cwe_refs = set()
        import re

        cwe_pattern = r"\b(cwe-\d+|cwe\s+\d+)\b"
        for match in re.finditer(cwe_pattern, normalized_text):
            cwe_refs.add(match.group().replace(" ", "-"))

        # Combine all findings
        return found_vulns.union(cwe_refs)

    def _extract_code_elements(self, text: str) -> Set[str]:
        """Extract code-related elements from text"""
        # Code-related terms to look for
        code_elements = [
            "function",
            "method",
            "class",
            "variable",
            "parameter",
            "return value",
            "argument",
            "exception",
            "error handling",
            "conditional",
            "loop",
            "iteration",
            "recursion",
            "data structure",
            "algorithm",
            "complexity",
            "interface",
            "implementation",
            "inheritance",
            "polymorphism",
            "public",
            "private",
            "protected",
            "static",
            "instance",
            "synchronization",
            "thread",
            "async",
            "await",
            "promise",
        ]

        # Find mentions of code elements
        found_elements = set()
        normalized_text = text.lower()

        for element in code_elements:
            if element in normalized_text:
                found_elements.add(element)

        # Extract code snippets
        import re

        code_pattern = r"`([^`]+)`|```[a-z]*\n([\s\S]*?)\n```"

        for match in re.finditer(code_pattern, text):
            # Get the code snippet (either from inline or block format)
            snippet = match.group(1) or match.group(2)
            if snippet:
                found_elements.add(f"code: {snippet[:50]}...")

        return found_elements

    def _extract_keywords(self, text: str) -> List[str]:
        """Extract important keywords from text"""
        # Tokenize and normalize
        words = [word.lower() for word in text.split() if len(word) > 2]

        # Remove stopwords
        stopwords = {
            "the",
            "and",
            "in",
            "of",
            "to",
            "a",
            "is",
            "that",
            "for",
            "on",
            "with",
            "as",
            "an",
            "by",
            "at",
            "from",
            "be",
            "this",
            "are",
            "or",
            "it",
            "was",
            "not",
            "but",
            "have",
            "has",
            "had",
            "they",
            "their",
            "them",
            "these",
            "those",
            "we",
            "you",
            "he",
            "she",
            "his",
            "her",
            "our",
            "your",
            "my",
            "can",
            "will",
            "would",
            "should",
            "could",
            "may",
            "might",
            "must",
            "need",
            "than",
            "then",
            "when",
            "what",
            "who",
            "how",
            "why",
            "where",
            "which",
            "if",
            "any",
            "all",
            "some",
            "such",
            "very",
            "just",
            "more",
            "most",
            "also",
        }

        keywords = [word for word in words if word not in stopwords]

        # Remove duplicates while preserving order
        seen = set()
        unique_keywords = [x for x in keywords if not (x in seen or seen.add(x))]

        return unique_keywords

    def _calculate_text_similarity(self, text1: str, text2: str) -> float:
        """Calculate similarity between two texts"""
        # Normalize texts
        text1_norm = self._normalize_text(text1)
        text2_norm = self._normalize_text(text2)

        # Tokenize into words
        words1 = set(text1_norm.split())
        words2 = set(text2_norm.split())

        # Calculate Jaccard similarity
        if not words1 or not words2:
            return 0.0

        intersection = words1.intersection(words2)
        union = words1.union(words2)

        return len(intersection) / len(union)

    def _is_similar(self, text1: str, text2: str, threshold: float = 0.6) -> bool:
        """Check if two texts are similar above a threshold"""
        similarity = self._calculate_text_similarity(text1, text2)
        return similarity >= threshold

    def _calculate_set_overlap(self, set1: Set[str], set2: Set[str]) -> float:
        """Calculate overlap between two sets of strings"""
        if not set1 or not set2:
            return 0.0

        # Check each item in set1 for similarity with items in set2
        matches = 0
        for item1 in set1:
            if any(self._is_similar(item1, item2) for item2 in set2):
                matches += 1

        # Calculate overlap ratio
        return matches / max(len(set1), len(set2))

    def _check_repetition(self, text: str) -> float:
        """Check for repetitive content and return a penalty score"""
        # Split into sentences
        sentences = [s.strip() for s in text.split(".") if s.strip()]

        if len(sentences) <= 1:
            return 0.0

        # Calculate sentence similarities
        similarities = []
        for i in range(len(sentences)):
            for j in range(i + 1, len(sentences)):
                similarity = self._calculate_text_similarity(sentences[i], sentences[j])
                similarities.append(similarity)

        # Calculate average similarity
        avg_similarity = sum(similarities) / len(similarities) if similarities else 0

        # Convert to penalty (higher similarity = higher penalty)
        repetition_penalty = max(0.0, avg_similarity - 0.3) * 1.5
        return min(0.5, repetition_penalty)

    def _check_internal_consistency(self, text: str) -> float:
        """Check for internal consistency and contradictions"""
        # Split into sentences
        sentences = [s.strip() for s in text.split(".") if s.strip()]

        if len(sentences) <= 2:
            return 0.9  # Short texts are generally consistent

        # Check for contradiction markers
        contradiction_markers = [
            "however,",
            "but ",
            "although",
            "contrary",
            "despite",
            "nevertheless",
            "on the other hand",
            "conversely",
            "in contrast",
            "instead",
        ]

        # Count contradiction markers
        contradiction_count = sum(
            1
            for sentence in sentences
            for marker in contradiction_markers
            if marker in sentence.lower()
        )

        # Calculate base consistency score (penalize for too many contradictions)
        base_consistency = max(0.5, 1.0 - (contradiction_count / len(sentences) * 0.5))

        # Look for direct contradictions
        contradiction_penalty = 0.0

        # Simple contradiction detection (can be enhanced)
        affirmations = {}
        negations = {}

        for sentence in sentences:
            sentence_lower = sentence.lower()

            # Extract key phrases
            words = sentence_lower.split()
            for i in range(len(words) - 1):
                phrase = f"{words[i]} {words[i + 1]}"

                # Check for negation
                is_negated = any(
                    neg in sentence_lower
                    for neg in [
                        "not",
                        "no ",
                        "never",
                        "isn't",
                        "aren't",
                        "won't",
                        "don't",
                        "doesn't",
                        "can't",
                        "cannot",
                    ]
                )

                # Register phrase
                if is_negated:
                    negations[phrase] = negations.get(phrase, 0) + 1
                else:
                    affirmations[phrase] = affirmations.get(phrase, 0) + 1

        # Check for phrases that appear in both affirmative and negative form
        contradictory_phrases = 0
        for phrase in set(affirmations.keys()).intersection(set(negations.keys())):
            contradictory_phrases += 1

        # Apply penalty for contradictory phrases
        if len(sentences) > 0:
            contradiction_penalty = min(0.3, contradictory_phrases / len(sentences) * 0.1)

        # Final consistency score
        consistency_score = max(0.3, base_consistency - contradiction_penalty)
        return consistency_score

    def _normalize_text(self, text: Optional[str]) -> str:
        """Normalize text for comparison"""
        if not text:
            return ""

        # Convert to lowercase
        text = text.lower()

        # Remove punctuation
        for char in ",.;:!?()[]{}\"'":
            text = text.replace(char, " ")

        # Replace multiple whitespace with single space
        import re

        text = re.sub(r"\s+", " ", text).strip()

        return text

    def _ensure_text(self, content: Any) -> str:
        """Ensure content is in text format"""
        if content is None:
            return ""

        if isinstance(content, str):
            return content

        # Handle dictionary
        if isinstance(content, dict):
            try:
                return json.dumps(content)
            except Exception:
                return str(content)

        # Handle list
        if isinstance(content, list):
            try:
                return json.dumps(content)
            except Exception:
                return str(content)

        # Default: convert to string
        return str(content)

    def _get_domain_terms(self, domain: str) -> List[str]:
        """Get domain-specific terminology"""
        # Security domain terms
        if domain == "security_analysis":
            return [
                "vulnerability",
                "exploit",
                "attack",
                "payload",
                "injection",
                "overflow",
                "authentication",
                "authorization",
                "encryption",
                "integrity",
                "confidentiality",
                "availability",
                "threat",
                "risk",
                "mitigation",
                "remediation",
                "patch",
                "CVE",
                "CWE",
            ]

        # Code analysis domain terms
        if domain == "code_analysis" or domain == "code_explanation":
            return [
                "function",
                "class",
                "method",
                "variable",
                "parameter",
                "return",
                "loop",
                "condition",
                "exception",
                "error",
                "object",
                "instance",
                "inheritance",
                "interface",
                "implementation",
                "algorithm",
                "complexity",
                "performance",
                "memory",
                "thread",
            ]

        # Binary analysis domain terms
        if domain == "binary_analysis":
            return [
                "assembly",
                "instruction",
                "function",
                "address",
                "register",
                "memory",
                "stack",
                "heap",
                "pointer",
                "disassembly",
                "opcode",
                "call",
                "jump",
                "return",
                "procedure",
                "library",
                "symbolic",
                "execution",
                "trace",
                "debug",
                "breakpoint",
                "compile",
            ]

        # Default: empty list
        return []

    def _get_improvement_suggestion(self, metric: str, score: float, domain: Optional[str]) -> str:
        """Get improvement suggestion based on metric and score"""
        # Generic improvements by metric
        if metric == "accuracy":
            return "Improve factual correctness by enhancing knowledge retrieval and reasoning."

        if metric == "completeness":
            return "Ensure all relevant aspects are covered in responses, add checks for missing information."

        if metric == "precision":
            return "Reduce irrelevant information and focus responses more tightly on the query."

        if metric == "recall":
            return (
                "Improve ability to retrieve all relevant information by enhancing context search."
            )

        if metric == "relevance":
            return "Strengthen query understanding to ensure outputs address the specific question asked."

        if metric == "efficiency":
            return "Optimize token usage and response generation time through prompt engineering."

        if metric == "consistency":
            return "Improve logical coherence and reduce contradictions within responses."

        if metric == "reasoning":
            return "Enhance logical progression and explicit reasoning steps in responses."

        if metric == "specificity":
            return "Include more concrete details, examples, and precise terminology in responses."

        # Default suggestion
        return "Review recent performance data and implement targeted improvements."

    def _get_trend_suggestion(self, metric: str, trend: float, domain: Optional[str]) -> str:
        """Get suggestion for addressing declining trend"""
        # Generic trend-based suggestions
        magnitude = abs(trend)

        if magnitude < 0.1:
            severity = "slight"
        elif magnitude < 0.2:
            severity = "moderate"
        else:
            severity = "significant"

        # Base suggestion on metric
        if metric == "accuracy":
            return f"Address {severity} decline in accuracy by reviewing knowledge sources and fact-checking procedures."

        if metric == "completeness":
            return f"Counteract {severity} decline in completeness by adding checklist verification for key information."

        if metric == "precision":
            return f"Reverse {severity} decline in precision by implementing stricter relevance filtering."

        if metric == "recall":
            return f"Improve declining recall ({severity}) by expanding context retrieval or knowledge access."

        if metric == "relevance":
            return f"Address {severity} decline in relevance with improved query understanding techniques."

        if metric == "efficiency":
            return f"Optimize to reverse {severity} efficiency decline through prompt refinement or caching."

        if metric == "consistency":
            return (
                f"Improve declining consistency ({severity}) with consistency verification steps."
            )

        if metric == "reasoning":
            return f"Enhance reasoning to address {severity} decline by implementing structured reasoning frameworks."

        if metric == "specificity":
            return f"Counter {severity} decline in specificity by incorporating more concrete examples and details."

        # Default suggestion
        return f"Investigate causes of the {severity} performance decline and implement targeted improvements."
