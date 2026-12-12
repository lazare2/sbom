import { Link } from "react-router";
import { Select } from "../components/ui.tsx";
import { useEnvironment } from "./EnvironmentProvider.tsx";

/** The page comparing every project across environments. A page, not an environment. */
export const ALL_ENVIRONMENTS_PATH = "/environments-overview";

/**
 * The header control naming which estate every figure on the page describes.
 *
 * Always visible, including when there is only one environment. A control that appears
 * the day a second estate is created is a control nobody has ever seen before at the
 * moment they most need to understand it.
 *
 * It lists environments only. With two or more, a link under the list leads to the
 * cross-environment page (also in the menu), for people who look for it here.
 */
export function EnvironmentSwitcher() {
  const { environments, current, select } = useEnvironment();
  const only = environments.length === 1;
  const multi = environments.length >= 2;

  const options = environments.map((e) => ({
    value: e.id,
    label: e.isProduction && !/prod/i.test(e.name) ? `${e.name} (production)` : e.name,
  }));

  return (
    <div className="flex items-center gap-1.5">
      <span className="text-xs uppercase tracking-wide text-text-faint">Environment</span>
      {/* Not disabled when there is one option: a greyed control reads as broken. */}
      <div className={`w-[220px] [&_[data-select]]:w-full ${only ? "" : "[&>button]:border-accent/40 [&>button]:bg-accent-subtle [&>button]:font-medium [&>button]:text-accent"}`}>
        <Select
          value={current.id}
          ariaLabel="Environment"
          onChange={(id) => select(id)}
          options={options}
          footer={
            multi
              ? (close) => (
                  <Link
                    to={ALL_ENVIRONMENTS_PATH}
                    onClick={close}
                    className="block px-3 py-2 text-sm font-medium text-accent hover:bg-bg-subtle"
                  >
                    Compare all environments →
                  </Link>
                )
              : undefined
          }
        />
      </div>
    </div>
  );
}
