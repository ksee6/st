/**
 * @file Yaml.hpp
 * @brief Unified JSON, JSONC, and YAML stringification and parsing for ::Bough.
 */

#ifndef ST_YAML_HPP
#define ST_YAML_HPP

#include "Bough.hpp"

namespace Record {

String stringifyJSON(const Bough &bough, u32 identation = 0);
String stringifyYaml(const Bough &bough, u32 identation = 4);

bool parseYaml(const String &string, Bough &bough);

} // namespace Record

#endif // ST_YAML_HPP
