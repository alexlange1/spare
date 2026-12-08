import { ScrollX } from "@/components/ScrollX";
import { PROTOCOL, describeConstraints, enumValues, modelDoc, type FieldDoc } from "@/lib/reference";

// API reference tables rendered from src/generated/protocol.json (the Python wire models).

function formatDefault(value: unknown): string {
  return value === null ? "null" : JSON.stringify(value);
}

function FieldRows({ fields }: { fields: FieldDoc[] }) {
  return (
    <>
      {fields.map((f) => (
        <tr key={f.name}>
          <td>
            <code>{f.name}</code>
            {!f.required && <span className="ml-1 text-[13px] text-grey">optional</span>}
          </td>
          <td>
            <code>{f.type}</code>
          </td>
          <td className="text-grey">
            {[
              f.description,
              describeConstraints(f.constraints),
              f.default !== undefined && !(Array.isArray(f.default) && f.default.length === 0) ? `default ${formatDefault(f.default)}` : "",
            ]
              .filter(Boolean)
              .join(" · ")}
          </td>
        </tr>
      ))}
    </>
  );
}

/** The fields of one wire model, e.g. <Fields model="LeaseCreate" />. */
export function Fields({ model }: { model: string }) {
  const doc = modelDoc(model);
  return (
    <ScrollX label={`${model} fields`} className="my-5">
      <table className="min-w-[600px]">
        <thead>
          <tr>
            <th>{model}</th>
            <th>Type</th>
            <th>Notes</th>
          </tr>
        </thead>
        <tbody>
          <FieldRows fields={doc.fields} />
        </tbody>
      </table>
    </ScrollX>
  );
}

/** Every device action with its arguments, from the Action union. */
export function ActionTable() {
  return (
    <ScrollX label="Device actions" className="my-5">
      <table className="min-w-[600px]">
        <thead>
          <tr>
            <th>action</th>
            <th>Arguments</th>
            <th>Notes</th>
          </tr>
        </thead>
        <tbody>
          {PROTOCOL.actions.map((a) => (
            <tr key={a.action}>
              <td>
                <code>{a.action}</code>
              </td>
              <td>
                {a.fields.length === 0 ? (
                  <span className="text-grey">none</span>
                ) : (
                  a.fields.map((f, i) => (
                    <span key={f.name}>
                      <code>
                        {f.name}
                        {f.required ? "" : "?"}
                      </code>
                      {i < a.fields.length - 1 ? " " : ""}
                    </span>
                  ))
                )}
              </td>
              <td className="text-grey">
                {a.fields
                  .map((f) => {
                    const limits = describeConstraints(f.constraints);
                    const dflt = f.default !== undefined && f.default !== null ? `default ${formatDefault(f.default)}` : "";
                    const text = [limits, dflt].filter(Boolean).join(", ");
                    return text ? `${f.name}: ${text}` : "";
                  })
                  .concat(a.timeout_ms ? [`deadline ${a.timeout_ms / 1000} s`] : [])
                  .filter(Boolean)
                  .join(" · ")}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </ScrollX>
  );
}

/** Error codes with their HTTP status (ERROR_STATUS). */
export function ErrorTable() {
  return (
    <ScrollX label="Error codes" className="my-5">
      <table>
        <thead>
          <tr>
            <th>error</th>
            <th>HTTP status</th>
          </tr>
        </thead>
        <tbody>
          {Object.entries(PROTOCOL.error_status).map(([code, status]) => (
            <tr key={code}>
              <td>
                <code>{code}</code>
              </td>
              <td className="num text-[17px]">{status}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </ScrollX>
  );
}

/** The values of one enum, inline: <EnumValues name="Button" />. */
export function EnumValues({ name }: { name: string }) {
  const values = enumValues(name);
  return (
    <>
      {values.map((v, i) => (
        <span key={v}>
          <code>{v}</code>
          {i < values.length - 1 ? ", " : ""}
        </span>
      ))}
    </>
  );
}

/** One protocol constant, formatted with thousands separators when numeric. */
export function Constant({ name }: { name: string }) {
  const value = PROTOCOL.constants[name];
  if (value === undefined) throw new Error(`unknown constant ${name}: run npm run gen:protocol`);
  return <code>{typeof value === "number" ? value.toLocaleString("en-US").replace(/,/g, "_") : value}</code>;
}
