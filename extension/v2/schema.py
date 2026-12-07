from typing import Literal

from schema import BaseModel, ConfigDict, Field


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
    try:
        model = record.get('model') or record.get('request', {}).get('model')
        if model not in {'gemma3:4b', 'gemma3:12b'}:
            raise ValueError('Unknown model')
        response = record['response']
        if response.get('done_reason') != 'stop':
            raise ValueError('Incomplete output')
        draft = Draft.model_validate_json(response['message']['content'])
        if (not set(draft.fact_ids).issubset({x['id'] for x in technical['facts']}) or
            not set(draft.source_ids).issubset(source_ids) or
            not set(draft.action_ids).issubset(technical['eligible_actions'])):
            raise ValueError('Unknown or ineligible reference')
        return dict(status='unverified_draft', model=model, experimental=model=='gemma3:12b', **draft.model_dump())
    except (ValueError, KeyError, TypeError, AttributeError):
        return dict(status='rejected_draft')
