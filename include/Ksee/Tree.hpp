/**
 * @file Tree.hpp
 * @brief Compatibility forwarding header aliasing Tree -> Bough.
 */

#ifndef KSEE_TREE_HPP
#define KSEE_TREE_HPP

#include "Bough.hpp"
#include "Yaml.hpp"
#include "Petrify.hpp"

namespace Ksee {

using Tree = Bough;
using TreeRoot = BoughRoot;
using TreeProxy = BoughProxy;

} // namespace Ksee

#endif // KSEE_TREE_HPP
