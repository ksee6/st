/**
 * @file Yaml.hpp
 * @brief Unified JSON, JSONC, and YAML stringification and parsing for Ksee::Bough.
 */

#ifndef KSEE_YAML_HPP
#define KSEE_YAML_HPP

#include "Bough.hpp"

namespace Ksee {

String stringifyJSON(const Bough &bough, u32 identation = 0);
String stringifyYaml(const Bough &bough, u32 identation = 4);

bool parseYaml(const String &string, Bough &bough);
bool parseYamlWithTyps(const Array<Typ> &th, const String &string, Bough &bough);

} // namespace Ksee

#endif // KSEE_YAML_HPP
