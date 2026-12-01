import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  analyzeSchemaCompatibility as analyze,
  LIMITS,
  projectJsonSchema,
} from './index';
const result = (
  previousSchema: unknown,
  currentSchema: unknown,
  direction: 'input' | 'output' = 'input',
) => analyze({ previousSchema, currentSchema, direction });
const object = (
  properties: Record<string, unknown> = {},
  required: string[] = [],
  additionalProperties: unknown = false,
) => ({ type: 'object', properties, required, additionalProperties });

describe('numeric bounds and finite value intersections (C-02)', () => {
  it.each([
    [{ minimum: 10, exclusiveMinimum: 0 }, 'lower', 10, false],
    [{ minimum: 0, exclusiveMinimum: 10 }, 'lower', 10, true],
    [{ minimum: 10, exclusiveMinimum: 10 }, 'lower', 10, true],
    [{ maximum: 0, exclusiveMaximum: 10 }, 'upper', 0, false],
    [{ maximum: 10, exclusiveMaximum: 0 }, 'upper', 0, true],
    [{ maximum: 10, exclusiveMaximum: 10 }, 'upper', 10, true],
  ] as const)(
    'keeps the strictest bound in %j',
    (bounds, key, value, exclusive) => {
      expect(projectJsonSchema({ type: 'number', ...bounds })).toMatchObject({
        schema: { [key]: { value, exclusive } },
        limitations: [],
      });
    },
  );

  it.each([
    [{ minimum: 5 }, { minimum: 10, exclusiveMinimum: 0 }],
    [{ maximum: 10 }, { maximum: 0, exclusiveMaximum: 20 }],
  ])('does not hide a narrowing inclusive bound', (wide, narrow) => {
    for (const project of [(value: unknown) => value, projectJsonSchema]) {
      const a = project({ type: 'number', ...wide });
      const b = project({ type: 'number', ...narrow });
      expect(result(a, b).status).toBe('breaking');
      expect(result(b, a).status).toBe('compatible');
      expect(result(a, b, 'output').status).toBe('compatible');
      expect(result(b, a, 'output').status).toBe('breaking');
    }
  });

  it('detects empty intervals after merging all four bounds', () => {
    const schema = {
      minimum: 10,
      exclusiveMinimum: 0,
      maximum: 5,
      exclusiveMaximum: 20,
    };
    expect(result(schema, schema)).toMatchObject({
      status: 'indeterminate',
      findings: [
        expect.objectContaining({ reasonCode: 'INVALID_SCHEMA_SHAPE' }),
      ],
    });
  });

  it.each([
    ['a', ['b']],
    ['a', []],
    [{ a: 1 }, [{ a: 2 }]],
  ])('rejects an empty const/enum intersection', (constant, enumeration) => {
    const before = { const: constant };
    const after = { const: constant, enum: enumeration };
    expect(projectJsonSchema(after)).toMatchObject({ schema: { values: [] } });
    for (const direction of ['input', 'output'] as const)
      expect(result(before, after, direction)).toMatchObject({
        status: 'indeterminate',
        findings: [
          expect.objectContaining({ reasonCode: 'INVALID_SCHEMA_SHAPE' }),
        ],
      });
  });

  it('does not call the reported string const/enum contradiction compatible', () => {
    expect(
      result(
        { type: 'string', const: 'a' },
        { type: 'string', const: 'a', enum: ['b'] },
      ).status,
    ).toBe('indeterminate');
  });

  it.each([
    ['a', ['b', 'a', 'a']],
    [{ a: 1, b: 2 }, [{ b: 2, a: 1 }]],
    [
      [1, 2],
      [
        [1, 2],
        [2, 1],
      ],
    ],
  ])(
    'preserves a nonempty const/enum intersection',
    (constant, enumeration) => {
      const before = { const: constant };
      const after = { const: constant, enum: enumeration };
      expect(projectJsonSchema(after)).toEqual(projectJsonSchema(before));
      expect(result(before, after).status).toBe('compatible');
    },
  );

  it.each([null, 'a', {}, 123])(
    'validates enum shape beside const: %j',
    (enumeration) => {
      expect(
        result({ const: 'a' }, { const: 'a', enum: enumeration }),
      ).toMatchObject({
        status: 'indeterminate',
        findings: [
          expect.objectContaining({
            reasonCode: 'INVALID_SCHEMA_SHAPE',
            path: '$/enum',
          }),
        ],
      });
    },
  );

  it('enforces the enum limit even beside const', () => {
    const schema = {
      const: 0,
      enum: Array.from({ length: LIMITS.enumValues + 1 }, (_, i) => i),
    };
    expect(result({ const: 0 }, schema)).toMatchObject({
      status: 'indeterminate',
      findings: [
        expect.objectContaining({
          reasonCode: 'SCHEMA_ANALYSIS_LIMIT_REACHED',
          path: '$/enum',
        }),
      ],
    });
  });
});

describe('top schemas and keyword findings (H-09)', () => {
  it.each([
    [true, {}],
    [{}, true],
    [
      true,
      {
        type: [
          'null',
          'boolean',
          'object',
          'array',
          'number',
          'integer',
          'string',
        ],
      },
    ],
    [{ type: 'object' }, { type: 'object', properties: { b: {} } }],
    [{ type: 'array' }, { type: 'array', items: {} }],
    [{ type: 'object' }, { type: 'object', additionalProperties: {} }],
    [
      true,
      {
        items: {},
        additionalProperties: {},
        properties: { b: {} },
        required: [],
        minLength: 0,
        minItems: 0,
      },
    ],
  ])('accepts equivalent unrestricted schemas: %j -> %j', (before, after) => {
    for (const direction of ['input', 'output'] as const) {
      const value = result(before, after, direction);
      expect(value.status).toBe('compatible');
      expect(
        value.findings.every(
          (finding) => finding.classification === 'non_breaking',
        ),
      ).toBe(true);
    }
  });

  it.each([
    { enum: ['a'] },
    { minimum: 1 },
    { maximum: 1 },
    { minLength: 1 },
    { maxLength: 100 },
    { minItems: 1 },
    { maxItems: 100 },
    { required: ['b'] },
    { properties: { b: { type: 'string' } } },
    { items: { type: 'string' } },
    { additionalProperties: { type: 'string' } },
    { items: false },
    { additionalProperties: false },
    { type: 'string' },
  ])('does not mistake a narrowed schema for top: %j', (schema) => {
    expect(result(true, schema).status).toBe('breaking');
    expect(result(schema, true, 'output').status).toBe('breaking');
  });

  it.each([
    ['number', 'maximum', 'UPPER_BOUND_LOWERED', 'UPPER_BOUND_RAISED'],
    ['string', 'maxLength', 'MAX_LENGTH_LOWERED', 'MAX_LENGTH_RAISED'],
    ['array', 'maxItems', 'MAX_ITEMS_LOWERED', 'MAX_ITEMS_RAISED'],
  ])(
    'uses positive infinity for an absent %s %s',
    (type, keyword, narrowed, widened) => {
      const wide = { type };
      const narrow = { type, [keyword]: 100 };
      for (const direction of ['input', 'output'] as const) {
        expect(result(wide, narrow, direction).findings).toEqual([
          expect.objectContaining({
            reasonCode: narrowed,
            classification: direction === 'input' ? 'breaking' : 'non_breaking',
          }),
        ]);
        expect(result(narrow, wide, direction).findings).toEqual([
          expect.objectContaining({
            reasonCode: widened,
            classification: direction === 'input' ? 'non_breaking' : 'breaking',
          }),
        ]);
      }
    },
  );

  it.each([
    [
      'minimum',
      'exclusiveMinimum',
      0,
      'LOWER_BOUND_RAISED',
      'LOWER_BOUND_LOWERED',
    ],
    [
      'maximum',
      'exclusiveMaximum',
      10,
      'UPPER_BOUND_LOWERED',
      'UPPER_BOUND_RAISED',
    ],
  ])(
    'reports exclusive-only %s changes beside a relaxed sibling',
    (inclusive, exclusive, value, narrowed, widened) => {
      const a = object(
        {
          x: { type: 'number', [inclusive]: value },
          y: { type: 'string', maxLength: 10 },
        },
        [],
        true,
      );
      const b = object(
        {
          x: { type: 'number', [exclusive]: value },
          y: { type: 'string', maxLength: 100 },
        },
        [],
        true,
      );
      for (const direction of ['input', 'output'] as const) {
        expect(result(a, b, direction)).toMatchObject({
          status: 'breaking',
          findings: [
            expect.objectContaining({
              path: `$/properties/x/${inclusive}`,
              reasonCode: narrowed,
              classification:
                direction === 'input' ? 'breaking' : 'non_breaking',
              before: { value, exclusive: false },
              after: { value, exclusive: true },
            }),
            expect.objectContaining({
              path: '$/properties/y/maxLength',
              reasonCode: 'MAX_LENGTH_RAISED',
              classification:
                direction === 'input' ? 'non_breaking' : 'breaking',
            }),
          ],
        });
        expect(result(b, a, direction).findings[0]).toMatchObject({
          reasonCode: widened,
          classification: direction === 'input' ? 'non_breaking' : 'breaking',
        });
      }
    },
  );

  it.each([
    [true, { type: 'string' }],
    [{ type: 'number' }, { type: 'integer' }],
  ])(
    'classifies schema-valued additionalProperties by containment',
    (wide, narrow) => {
      const a = object({}, [], wide),
        b = object({}, [], narrow);
      for (const direction of ['input', 'output'] as const) {
        expect(result(a, b, direction).findings).toEqual([
          expect.objectContaining({
            reasonCode: 'ADDITIONAL_PROPERTIES_RESTRICTED',
            classification: direction === 'input' ? 'breaking' : 'non_breaking',
          }),
        ]);
        expect(result(b, a, direction).findings).toEqual([
          expect.objectContaining({
            reasonCode: 'ADDITIONAL_PROPERTIES_RELAXED',
            classification: direction === 'input' ? 'non_breaking' : 'breaking',
          }),
        ]);
      }
    },
  );

  it('keeps incomparable additional-property policies restricted in both directions', () => {
    const a = object({}, [], { type: 'string' }),
      b = object({}, [], { type: 'number' });
    for (const direction of ['input', 'output'] as const)
      for (const [before, after] of [
        [a, b],
        [b, a],
      ])
        expect(result(before, after, direction).findings).toEqual([
          expect.objectContaining({
            reasonCode: 'ADDITIONAL_PROPERTIES_RESTRICTED',
            classification: 'breaking',
          }),
        ]);
  });

  it.each([['a', 'c', 'd'], ['a', 'c'], ['c']])(
    'does not mistake enum replacement %j for widening',
    (...enumeration) => {
      const a = { enum: ['a', 'b'] },
        b = { enum: enumeration };
      for (const direction of ['input', 'output'] as const)
        expect(result(a, b, direction).findings).toEqual([
          expect.objectContaining({
            reasonCode: 'ENUM_NARROWED',
            classification: 'breaking',
          }),
        ]);
    },
  );

  it.each([
    [undefined, ['a'], 'ENUM_NARROWED', 'breaking'],
    [['a'], undefined, 'ENUM_WIDENED', 'non_breaking'],
    [['a', 'b'], ['a'], 'ENUM_NARROWED', 'breaking'],
    [['a'], ['a', 'b'], 'ENUM_WIDENED', 'non_breaking'],
  ] as const)(
    'classifies finite set containment independently',
    (a, b, code, inputLevel) => {
      expect(result({ enum: a }, { enum: b }).findings[0]).toMatchObject({
        reasonCode: code,
        classification: inputLevel,
      });
      expect(
        result({ enum: a }, { enum: b }, 'output').findings[0],
      ).toMatchObject({
        reasonCode: code,
        classification: inputLevel === 'breaking' ? 'non_breaking' : 'breaking',
      });
    },
  );

  it.each([
    ['string', { required: ['foo'] }],
    ['string', { properties: { foo: { type: 'number' } } }],
    ['string', { additionalProperties: false }],
    ['string', { minimum: 5, maximum: 10 }],
    ['string', { minItems: 1, maxItems: 3, items: false }],
    ['number', { minLength: 1, maxLength: 10 }],
  ] as const)('ignores non-applicable keywords on %s: %j', (type, keywords) => {
    const a = { type },
      b = { type, ...keywords };
    for (const direction of ['input', 'output'] as const)
      for (const [before, after] of [
        [a, b],
        [b, a],
      ]) {
        const value = result(before, after, direction);
        expect(value.status).toBe('compatible');
        expect(
          value.findings.every(
            (finding) => finding.classification === 'non_breaking',
          ),
        ).toBe(true);
      }
  });

  it.each([
    'type',
    'enum',
    'lengths',
    'items',
    'properties',
    'required',
    'additionalProperties',
  ])('does not share classification between mixed %s changes', (kind) => {
    const wide = { type: 'string', minLength: 1, maxLength: 10 };
    const narrow = { type: 'string', minLength: 2, maxLength: 5 };
    const pairs: Record<string, [unknown, unknown]> = {
      type: [
        { type: ['string', 'number'], minLength: 2 },
        { type: 'string', minLength: 1 },
      ],
      enum: [
        { type: 'string', enum: ['a'], maxLength: 5 },
        { type: 'string', enum: ['a', 'b'], maxLength: 2 },
      ],
      lengths: [
        { type: 'string', minLength: 2, maxLength: 5 },
        { type: 'string', minLength: 1, maxLength: 4 },
      ],
      items: [
        { type: 'array', minItems: 1, items: wide },
        { type: 'array', minItems: 0, items: narrow },
      ],
      properties: [
        object({ a: wide, b: narrow }),
        object({ a: narrow, b: wide }),
      ],
      required: [object({ a: wide }, ['a']), object({ a: narrow })],
      additionalProperties: [
        object({}, [], wide),
        object({ b: true }, ['b'], narrow),
      ],
    };
    const [a, b] = pairs[kind]!;
    for (const direction of ['input', 'output'] as const) {
      const findings = result(a, b, direction).findings;
      expect(
        findings.some((finding) => finding.classification === 'breaking'),
      ).toBe(true);
      expect(
        findings.some((finding) => finding.classification === 'non_breaking'),
      ).toBe(true);
    }
  });
});

describe('schema shape, local references, and annotation positions (M-10)', () => {
  it.each([123, null, true, {}, [], ['string', 123], ['invalid'], '', [null]])(
    'limits invalid type %j',
    (type) => {
      expect(result({}, { type })).toMatchObject({
        status: 'indeterminate',
        findings: [
          expect.objectContaining({
            reasonCode: 'INVALID_SCHEMA_SHAPE',
            path: '$/type',
          }),
        ],
      });
    },
  );

  it.each(['string', ['integer', 'string'], ['string', 'string']])(
    'retains valid type %j',
    (type) => {
      expect(projectJsonSchema({ type }).limitations).toEqual([]);
      expect(result({ type }, { type }).status).toBe('compatible');
    },
  );

  it.each([
    '#/__proto__',
    '#/constructor',
    '#/toString',
    '#/$defs/__proto__',
    '#/$defs/constructor',
    '#/$defs/toString',
    '#/%5F%5Fproto%5F%5F',
    '#/%',
    '#/missing',
  ])('rejects invalid or inherited reference %s', ($ref) => {
    const schema = { $defs: {}, $ref };
    expect(result(schema, schema)).toMatchObject({
      status: 'indeterminate',
      findings: [
        expect.objectContaining({
          reasonCode: 'LOCAL_REF_INVALID',
          path: '$/$ref',
        }),
      ],
    });
  });

  it.each([
    '-1',
    '01',
    '1.0',
    'length',
    'constructor',
    '__proto__',
    'toString',
    '-',
    '1',
    '9007199254740992',
  ])('rejects invalid array reference index %s', (index) => {
    const schema = {
      $defs: { list: [{ type: 'string' }] },
      $ref: `#/$defs/list/${index}`,
    };
    expect(result(schema, schema)).toMatchObject({
      status: 'indeterminate',
      findings: [expect.objectContaining({ reasonCode: 'LOCAL_REF_INVALID' })],
    });
  });

  it.each([
    ['a b', '#/$defs/a%20b'],
    ['a/b', '#/$defs/a%7E1b'],
    ['a~b', '#/$defs/a%7E0b'],
    ['café', '#/$defs/caf%C3%A9'],
    ['a', '#%2F$defs%2Fa'],
    ['%20', '#/$defs/%2520'],
  ])('decodes fragment reference %s / %s', (name, $ref) => {
    const schema = { $defs: { [name]: { type: 'string' } }, $ref };
    expect(projectJsonSchema(schema)).toMatchObject({
      schema: { types: ['string'] },
      limitations: [],
    });
  });

  it('resolves own array elements and own prototype-like object keys', () => {
    for (const name of ['__proto__', 'constructor', 'toString']) {
      const schema = {
        $defs: { [name]: { type: 'string' } },
        $ref: `#/$defs/${name}`,
      };
      expect(projectJsonSchema(schema)).toMatchObject({
        schema: { types: ['string'] },
        limitations: [],
      });
    }
    expect(
      projectJsonSchema({ $defs: { list: [true] }, $ref: '#/$defs/list/0' }),
    ).toMatchObject({ schema: true, limitations: [] });
  });

  it.each(['properties', '$defs'])(
    'does not mistake annotation-like names in %s for annotations',
    (map) => {
      for (const name of [
        'title',
        'description',
        'default',
        'examples',
        '$comment',
        'deprecated',
        'readOnly',
        'writeOnly',
      ]) {
        const a = { [map]: { [name]: { enum: ['a', 'b'] } } };
        const b = { [map]: { [name]: { enum: ['b', 'a'] } } };
        expect(result(a, b)).toMatchObject({
          status: 'compatible',
          findings: [],
        });
      }
    },
  );

  it.each(['properties', '$defs'])(
    'finds real annotations inside annotation-like %s names',
    (map) => {
      for (const name of ['title', 'description', 'default']) {
        const a = { [map]: { [name]: { type: 'string', title: 'before' } } };
        const b = { [map]: { [name]: { type: 'string', title: 'after' } } };
        expect(result(a, b)).toMatchObject({
          status: 'informational',
          findings: [
            expect.objectContaining({ reasonCode: 'ANNOTATION_ONLY_CHANGE' }),
          ],
        });
      }
    },
  );

  it.each(['items', 'additionalProperties'])(
    'finds annotations in %s schemas',
    (keyword) => {
      expect(
        result(
          { [keyword]: { description: 'before' } },
          { [keyword]: { description: 'after' } },
        ).status,
      ).toBe('informational');
    },
  );

  it('ignores annotation-like data inside finite values and property map ordering', () => {
    const a = { enum: [{ description: 'b' }, { description: 'a' }] };
    const b = { enum: [{ description: 'a' }, { description: 'b' }] };
    expect(result(a, b)).toMatchObject({ status: 'compatible', findings: [] });
    expect(
      result(
        { properties: { title: { title: 'x' }, default: { title: 'y' } } },
        { properties: { default: { title: 'y' }, title: { title: 'x' } } },
      ),
    ).toMatchObject({ status: 'compatible', findings: [] });
  });
});
describe('directional JSON Schema compatibility', () => {
  it.each([
    [
      'required added',
      object({ x: { type: 'string' } }),
      object({ x: { type: 'string' } }, ['x']),
      'breaking',
    ],
    [
      'required removed',
      object({ x: { type: 'string' } }, ['x']),
      object({ x: { type: 'string' } }),
      'compatible',
    ],
    ['number to integer', { type: 'number' }, { type: 'integer' }, 'breaking'],
    [
      'integer to number',
      { type: 'integer' },
      { type: 'number' },
      'compatible',
    ],
    ['enum narrowed', { enum: ['a', 'b'] }, { enum: ['a'] }, 'breaking'],
    ['enum widened', { enum: ['a'] }, { enum: ['a', 'b'] }, 'compatible'],
    [
      'minimum raised',
      { type: 'number', minimum: 0 },
      { type: 'number', minimum: 10 },
      'breaking',
    ],
    [
      'minimum lowered',
      { type: 'number', minimum: 10 },
      { type: 'number', minimum: 0 },
      'compatible',
    ],
    [
      'maximum lowered',
      { type: 'number', maximum: 100 },
      { type: 'number', maximum: 50 },
      'breaking',
    ],
    [
      'maximum raised',
      { type: 'number', maximum: 50 },
      { type: 'number', maximum: 100 },
      'compatible',
    ],
    [
      'minLength raised',
      { type: 'string', minLength: 1 },
      { type: 'string', minLength: 2 },
      'breaking',
    ],
    [
      'minLength lowered',
      { type: 'string', minLength: 2 },
      { type: 'string', minLength: 1 },
      'compatible',
    ],
    [
      'maxLength lowered',
      { type: 'string', maxLength: 4 },
      { type: 'string', maxLength: 3 },
      'breaking',
    ],
    [
      'maxLength raised',
      { type: 'string', maxLength: 3 },
      { type: 'string', maxLength: 4 },
      'compatible',
    ],
    [
      'additional properties restricted',
      object({}, [], true),
      object({}, [], false),
      'breaking',
    ],
    [
      'additional properties relaxed',
      object({}, [], false),
      object({}, [], true),
      'compatible',
    ],
  ] as const)('%s input', (_name, previous, current, status) =>
    expect(result(previous, current).status).toBe(status),
  );
  it.each([
    [
      'required removed',
      object({ x: { type: 'string' } }, ['x']),
      object({ x: { type: 'string' } }),
      'breaking',
    ],
    [
      'number to integer',
      { type: 'number' },
      { type: 'integer' },
      'compatible',
    ],
    ['integer to number', { type: 'integer' }, { type: 'number' }, 'breaking'],
    ['enum narrowed', { enum: ['a', 'b'] }, { enum: ['a'] }, 'compatible'],
    ['enum widened', { enum: ['a'] }, { enum: ['a', 'b'] }, 'breaking'],
    [
      'range narrowed',
      { type: 'number', minimum: 0, maximum: 100 },
      { type: 'number', minimum: 10, maximum: 50 },
      'compatible',
    ],
    [
      'range widened',
      { type: 'number', minimum: 10, maximum: 50 },
      { type: 'number', minimum: 0, maximum: 100 },
      'breaking',
    ],
    [
      'additional properties restricted',
      object({}, [], true),
      object({}, [], false),
      'compatible',
    ],
    [
      'additional properties relaxed',
      object({}, [], false),
      object({}, [], true),
      'breaking',
    ],
  ] as const)('%s output', (_name, previous, current, status) =>
    expect(result(previous, current, 'output').status).toBe(status),
  );
  it('handles inclusive and exclusive boundaries', () => {
    expect(
      result(
        { type: 'number', minimum: 0 },
        { type: 'number', exclusiveMinimum: 0 },
      ).status,
    ).toBe('breaking');
    expect(
      result(
        { type: 'number', exclusiveMinimum: 0 },
        { type: 'number', minimum: 0 },
      ).status,
    ).toBe('compatible');
    expect(
      result(
        { type: 'number', maximum: 1 },
        { type: 'number', exclusiveMaximum: 1 },
      ).status,
    ).toBe('breaking');
  });
  it('does not call an optional declared property compatible when the previous object was open', () => {
    expect(
      result(
        { type: 'object' },
        { type: 'object', properties: { x: { type: 'string' } } },
      ).status,
    ).toBe('breaking');
  });
  it('recurses through nested objects and homogeneous arrays', () => {
    const a = object(
      {
        nested: object(
          { values: { type: 'array', items: { type: 'number' }, maxItems: 5 } },
          ['values'],
        ),
      },
      ['nested'],
    );
    const b = object(
      {
        nested: object(
          {
            values: { type: 'array', items: { type: 'integer' }, maxItems: 4 },
          },
          ['values'],
        ),
      },
      ['nested'],
    );
    expect(result(a, b).status).toBe('breaking');
    expect(result(a, b, 'output').status).toBe('compatible');
  });
  it('supports boolean schemas, const, and type arrays', () => {
    expect(result(false, true).status).toBe('compatible');
    expect(result(true, false).status).toBe('breaking');
    expect(result({ const: 'a' }, { enum: ['a', 'b'] }).status).toBe(
      'compatible',
    );
    expect(
      result({ type: ['integer', 'string'] }, { type: ['number', 'string'] })
        .status,
    ).toBe('compatible');
  });
  it('classifies annotation-only changes as informational', () =>
    expect(
      result(
        { type: 'string', description: 'a' },
        { type: 'string', description: 'b' },
      ).status,
    ).toBe('informational'));
  it.each([
    [
      { type: 'string', pattern: 'a' },
      { type: 'string', pattern: 'b' },
      'UNSUPPORTED_SCHEMA_KEYWORD',
    ],
    [
      { $schema: 'http://json-schema.org/draft-07/schema#', type: 'string' },
      { $schema: 'http://json-schema.org/draft-07/schema#', type: 'string' },
      'UNSUPPORTED_SCHEMA_DIALECT',
    ],
    [
      { $ref: 'https://example.com/schema' },
      { $ref: 'https://example.com/schema' },
      'REMOTE_REF_NOT_RESOLVED',
    ],
  ] as const)(
    'returns indeterminate for unsupported semantics',
    (a, b, reason) => {
      const value = result(a, b);
      expect(value.status).toBe('indeterminate');
      expect(value.findings[0]?.reasonCode).toBe(reason);
    },
  );
  it('resolves escaped local JSON pointers', () => {
    const a = { $defs: { 'a/b': { type: 'integer' } }, $ref: '#/$defs/a~1b' };
    const b = { $defs: { 'a/b': { type: 'number' } }, $ref: '#/$defs/a~1b' };
    expect(result(a, b).status).toBe('compatible');
  });
  it('terminates cyclic local references', () => {
    const cyclic = {
      $defs: { node: { $ref: '#/$defs/node' } },
      $ref: '#/$defs/node',
    };
    expect(result(cyclic, cyclic).status).toBe('indeterminate');
    expect(result(cyclic, cyclic).findings[0]?.reasonCode).toBe(
      'LOCAL_REF_CYCLE',
    );
  });
  it('fails boundedly for oversized enums and deep schemas', () => {
    expect(
      result(
        { enum: Array.from({ length: LIMITS.enumValues + 1 }, (_, i) => i) },
        { enum: [1] },
      ).status,
    ).toBe('indeterminate');
    let deep: unknown = { type: 'string' };
    for (let i = 0; i < LIMITS.depth + 2; i++)
      deep = { type: 'array', items: deep };
    expect(result(deep, deep).status).toBe('indeterminate');
  });
  it('does not ignore validation siblings beside a local ref', () => {
    const schema = {
      $defs: { value: { type: 'string' } },
      $ref: '#/$defs/value',
      minLength: 2,
    };
    expect(result(schema, schema)).toMatchObject({
      status: 'indeterminate',
      findings: [{ reasonCode: 'UNSUPPORTED_SCHEMA_KEYWORD' }],
    });
  });
  it.each([
    [{ type: 'number', minimum: 2, maximum: 1 }],
    [{ type: 'string', minLength: 2, maxLength: 1 }],
    [{ type: 'array', minItems: 2, maxItems: 1 }],
    [
      {
        type: 'object',
        required: ['missing'],
        additionalProperties: false,
      },
    ],
  ])(
    'does not prove compatibility for an internally empty fragment',
    (schema) => {
      expect(result(schema, schema).status).toBe('indeterminate');
      expect(result(schema, schema).findings[0]?.reasonCode).toBe(
        'INVALID_SCHEMA_SHAPE',
      );
    },
  );
  it('is deterministic across property, defs, enum, and required order', () => {
    const a = {
      $defs: { z: { type: 'string' }, a: { type: 'integer' } },
      type: 'object',
      properties: { z: { $ref: '#/$defs/z' }, a: { $ref: '#/$defs/a' } },
      required: ['z', 'a'],
      additionalProperties: false,
    };
    const b = {
      additionalProperties: false,
      required: ['a', 'z'],
      properties: { a: { $ref: '#/$defs/a' }, z: { $ref: '#/$defs/z' } },
      type: 'object',
      $defs: { a: { type: 'integer' }, z: { type: 'string' } },
    };
    expect(result(a, b)).toEqual(result(b, a));
    expect(result({ enum: ['b', 'a'] }, { enum: ['a', 'b'] })).toMatchObject({
      status: 'compatible',
      findings: [],
    });
  });
});

describe('annotation evidence', () => {
  it.each([
    'title',
    'description',
    'default',
    'examples',
    '$comment',
    'deprecated',
    'readOnly',
    'writeOnly',
  ])('ignores %s validation semantics', (keyword) => {
    const a = {
      type: 'string',
      [keyword]:
        keyword === 'examples'
          ? ['a']
          : ['deprecated', 'readOnly', 'writeOnly'].includes(keyword)
            ? true
            : 'a',
    };
    const b = {
      type: 'string',
      [keyword]:
        keyword === 'examples'
          ? ['b']
          : ['deprecated', 'readOnly', 'writeOnly'].includes(keyword)
            ? false
            : 'b',
    };
    expect(result(a, b).status).toBe('informational');
    expect(result(projectJsonSchema(a), projectJsonSchema(b)).status).toBe(
      'compatible',
    );
  });
  it('retains a required-field change beside annotation limitations', () => {
    const a = object({ x: { type: 'string', deprecated: true } });
    const b = { ...a, required: ['x'] };
    expect(result(projectJsonSchema(a), projectJsonSchema(b)).status).toBe(
      'breaking',
    );
    expect(result(projectJsonSchema(b), projectJsonSchema(a)).status).toBe(
      'compatible',
    );
  });
  it('does not erase a lost ref target from old annotation-sibling evidence', () => {
    const a = {
      $defs: { value: { type: 'string' } },
      $ref: '#/$defs/value',
      deprecated: true,
    };
    expect(result(projectJsonSchema(a), projectJsonSchema(a)).status).toBe(
      'indeterminate',
    );
  });
});

const keywordFixtures = [
  {
    type: 'string',
    title: 'Title',
    description: 'Description',
    default: 'x',
    examples: ['x'],
  },
  { type: 'string', deprecated: true, readOnly: true, writeOnly: false },
  { $defs: { x: { type: 'string' } }, $ref: '#/$defs/x', deprecated: true },
  { type: 'string', format: 'email' },
  { type: 'string', nullable: true },
  { anyOf: [{ type: 'string' }, { type: 'null' }] },
  { oneOf: [{ type: 'string' }, { type: 'null' }] },
  { const: 'a' },
  { type: 'object', additionalProperties: { type: 'string' } },
];

describe('keyword boundaries', () => {
  it.each(['format', 'nullable', 'anyOf', 'oneOf', 'unknownValidationKeyword'])(
    'keeps %s indeterminate without supported semantics',
    (keyword) => {
      const value =
        keyword === 'format'
          ? 'email'
          : keyword === 'nullable'
            ? true
            : [{ type: 'string' }];
      const a = { type: 'string' };
      const b = { ...a, [keyword]: value };
      for (const [before, after] of [
        [a, b],
        [b, a],
      ]) {
        expect(result(before, after).status).toBe('indeterminate');
        expect(
          result(projectJsonSchema(before), projectJsonSchema(after)).status,
        ).toBe('indeterminate');
      }
    },
  );
  it.each([
    'title',
    'description',
    'default',
    'examples',
    '$comment',
    'deprecated',
    'readOnly',
    'writeOnly',
  ])('resolves raw $ref with %s annotation siblings', (keyword) => {
    const a = {
      $defs: { x: { type: 'integer' } },
      $ref: '#/$defs/x',
      [keyword]: true,
    };
    const b = { ...a, $defs: { x: { type: 'number' } } };
    expect(result(a, b).status).toBe('compatible');
    expect(result(b, a).status).toBe('breaking');
  });
  it('never treats assertion siblings of $ref as annotations', () => {
    const a = {
      $defs: { x: { type: 'string' } },
      $ref: '#/$defs/x',
      minLength: 3,
      deprecated: true,
    };
    expect(result(a, a).status).toBe('indeterminate');
  });
  it.each([
    [{ enum: ['a', 'b'] }, { const: 'a' }],
    [
      { type: 'object', additionalProperties: true },
      { type: 'object', additionalProperties: false },
    ],
    [
      { type: 'object', additionalProperties: { type: 'number' } },
      { type: 'object', additionalProperties: { type: 'integer' } },
    ],
  ])(
    'preserves narrowing and widening for supported keyword forms',
    (wide, narrow) => {
      expect(
        result(projectJsonSchema(wide), projectJsonSchema(narrow)).status,
      ).toBe('breaking');
      expect(
        result(projectJsonSchema(narrow), projectJsonSchema(wide)).status,
      ).toBe('compatible');
    },
  );
  it('keeps the persisted projections byte-identical to 3e404b50', () => {
    expect(
      createHash('sha256')
        .update(JSON.stringify(keywordFixtures.map(projectJsonSchema)))
        .digest('hex'),
    ).toBe('bb9afe7e14b9a429a31c9eacb2bae0831f35ace05e4f5b9a7ef353995d9e585f');
  });
});

describe('finite values retain structural constraints', () => {
  it.each([
    [{ const: {} }, { type: 'object', required: ['x'], deprecated: true }],
    [
      { const: { x: 1 } },
      { type: 'object', properties: { x: { type: 'string' } }, readOnly: true },
    ],
    [
      { enum: [{ x: 1 }] },
      { type: 'object', additionalProperties: false, deprecated: false },
    ],
    [
      { const: ['x'] },
      { type: 'array', items: { type: 'number' }, writeOnly: true },
    ],
    [{ const: [] }, { type: 'array', minItems: 1, deprecated: true }],
    [{ const: [1, 2] }, { type: 'array', maxItems: 1, deprecated: true }],
  ])(
    'does not prove containment for a value rejected by nested constraints',
    (before, after) => {
      expect(
        result(projectJsonSchema(before), projectJsonSchema(after)).status,
      ).toBe('breaking');
      expect(
        result(projectJsonSchema(after), projectJsonSchema(before), 'output')
          .status,
      ).toBe('breaking');
    },
  );
  it('accepts finite nested values when all structural constraints hold', () => {
    const value = { const: { x: [1] } };
    const schema = {
      type: 'object',
      required: ['x'],
      additionalProperties: false,
      properties: {
        x: {
          type: 'array',
          minItems: 1,
          maxItems: 1,
          items: { type: 'number' },
        },
      },
      deprecated: true,
    };
    expect(
      result(projectJsonSchema(value), projectJsonSchema(schema)).status,
    ).toBe('compatible');
  });
});
