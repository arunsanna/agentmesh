#!/bin/bash
# Quick script to open generated figures for review
# Usage: ./view_figures.sh [figure_number]

FIGURES_DIR="../../paper/figures"

if [ $# -eq 0 ]; then
    echo "Opening all figures..."
    open "$FIGURES_DIR"/figure1_attack_taxonomy.png
    open "$FIGURES_DIR"/figure2_ablation_study.png
    open "$FIGURES_DIR"/figure3_baseline_comparison.png
    open "$FIGURES_DIR"/figure4_cross_model_heatmap.png
else
    echo "Opening Figure $1..."
    open "$FIGURES_DIR/figure${1}_"*.png
fi
