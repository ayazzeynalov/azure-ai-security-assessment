from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Draft(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    fact_ids: list[str] = Field(max_length=8)
    source_ids: list[str] = Field(max_length=4)
    action_ids: list[str] = Field(max_length=4)
    text: str = Field(max_length=800)
    priority_suggestion: Literal['P1', 'P2', 'P3', 'not_applicable', 'insufficient_evidence'] | None = None


def draft_schema(facts, sources, actions):
    schema = Draft.model_json_schema()
    for field, values in [('fact_ids', facts), ('source_ids', sources), ('action_ids', actions)]:
        if values:
            schema['properties'][field]['items']['enum'] = list(values)
        else:
            schema['properties'][field]['maxItems'] = 0
    return schema


def validate_draft(record, technical, source_ids):
    reason = 'malformed_record'
    try:
        model = record.get('model') or record.get('request', {}).get('model')
        if model not in {'gemma3:4b', 'gemma3:12b'}:
            return dict(status='rejected_draft', reason='model_not_enabled')
        response = record['response']
        if response.get('done_reason') != 'stop':
            return dict(status='rejected_draft', reason='incomplete_output')
        reason = 'schema_invalid'
        draft = Draft.model_validate_json(response['message']['content'])
        reason = 'malformed_record'
        if not set(draft.fact_ids).issubset({x['id'] for x in technical['facts']}):
            return dict(status='rejected_draft', reason='fact_unknown')
        if not set(draft.source_ids).issubset(source_ids):
            return dict(status='rejected_draft', reason='source_unknown')
        if not set(draft.action_ids).issubset(technical['eligible_actions']):
            return dict(status='rejected_draft', reason='action_ineligible')
        return dict(status='unverified_draft', model=model, experimental=model=='gemma3:12b', **draft.model_dump())
    except (ValueError, KeyError, TypeError, AttributeError):
        return dict(status='rejected_draft', reason=reason)
