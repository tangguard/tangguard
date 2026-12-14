# ADR-0004: Source addresses as constraints

Accepted · 2026-12-14

## Context

An address cannot distinguish two clients behind NAT or follow a laptop.

## Decision

Select the device by endpoint; bind pending requests and grants to the observed source as well.

## Consequences

A roaming source change requires a new request. Shared-source competition remains possible.
