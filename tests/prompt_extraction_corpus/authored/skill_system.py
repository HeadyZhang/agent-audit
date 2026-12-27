"""The `<skill_system>` shape reported in issue #8, reduced to the lines that matter.

The returned string is a section, not a whole prompt: in the project the report came
from, the caller inserts it into a larger system prompt template.
"""


def get_enabled_skills_for_config(config) -> str:
    return "\n".join(sorted(config.enabled_skills))


def get_skills_prompt_section(config) -> str:
    skills_list = get_enabled_skills_for_config(config)
    return f"""<skill_system>
You have access to the following skills:
{skills_list}
</skill_system>"""
