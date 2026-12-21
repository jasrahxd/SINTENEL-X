# Project presentation notes

## Problem
Security teams face large volumes of network and authentication events. Manually identifying unusual patterns can delay investigation and make prioritisation difficult.

## Proposed solution
SENTINEL X is a browser-based SOC prototype that scores security events using a supervised logistic regression model and coordinates an explainable four-stage investigation workflow.

## AIML concepts demonstrated
1. Supervised binary classification.
2. Feature engineering and normalisation.
3. Gradient descent and sigmoid activation.
4. Train/test split and accuracy calculation.
5. Rule-based explainability and multi-agent workflow orchestration.

## Honest description of the AI agents
The prototype uses four role-based software agents implemented as deterministic JavaScript modules. Each performs a separate stage and passes findings to the next. This is agent-style orchestration, not four autonomous LLM instances.

## Demo dataset
All built-in events and training examples are synthetic. Example IP addresses use documentation/private ranges and are not presented as live threat intelligence.

## Evaluation talking point
The project prioritises transparency: every alert includes a numerical risk score and behavioural evidence. The response stage recommends actions but requires a human analyst to approve them.
