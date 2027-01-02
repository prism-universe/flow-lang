//! Static type representations for Flow v0.5.

use std::collections::HashMap;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowType {
    Int,
    Float,
    Str,
    Bool,
    Unit,
    List(Box<FlowType>),
    Map(Box<FlowType>), // Map<String, V>
    Enum {
        name: String,
        type_args: Vec<FlowType>,
    },
    Record(String),
    RecordInst {
        name: String,
        type_args: Vec<FlowType>,
    },
    Fn {
        params: Vec<FlowType>,
        ret: Box<FlowType>,
    },
    Var(String),
}

impl FlowType {
    pub fn result(ok: FlowType, err: FlowType) -> Self {
        FlowType::Enum {
            name: "Result".to_string(),
            type_args: vec![ok, err],
        }
    }

    pub fn has_unresolved_var(&self) -> bool {
        match self {
            FlowType::Var(_) => true,
            FlowType::List(el) => el.has_unresolved_var(),
            FlowType::Map(v) => v.has_unresolved_var(),
            FlowType::Enum { type_args, .. } | FlowType::RecordInst { type_args, .. } => {
                type_args.iter().any(|a| a.has_unresolved_var())
            }
            FlowType::Fn { params, ret } => {
                params.iter().any(|p| p.has_unresolved_var()) || ret.has_unresolved_var()
            }
            _ => false,
        }
    }

    pub fn substitute(&self, mapping: &HashMap<String, FlowType>) -> FlowType {
        match self {
            FlowType::Var(name) => mapping.get(name).cloned().unwrap_or_else(|| self.clone()),
            FlowType::List(el) => FlowType::List(Box::new(el.substitute(mapping))),
            FlowType::Map(v) => FlowType::Map(Box::new(v.substitute(mapping))),
            FlowType::Enum { name, type_args } => FlowType::Enum {
                name: name.clone(),
                type_args: type_args.iter().map(|a| a.substitute(mapping)).collect(),
            },
            FlowType::RecordInst { name, type_args } => FlowType::RecordInst {
                name: name.clone(),
                type_args: type_args.iter().map(|a| a.substitute(mapping)).collect(),
            },
            FlowType::Fn { params, ret } => FlowType::Fn {
                params: params.iter().map(|p| p.substitute(mapping)).collect(),
                ret: Box::new(ret.substitute(mapping)),
            },
            _ => self.clone(),
        }
    }
}

impl fmt::Display for FlowType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FlowType::Int => write!(f, "Int"),
            FlowType::Float => write!(f, "Float"),
            FlowType::Str => write!(f, "String"),
            FlowType::Bool => write!(f, "Bool"),
            FlowType::Unit => write!(f, "Unit"),
            FlowType::List(el) => write!(f, "List<{}>", el),
            FlowType::Map(v) => write!(f, "Map<String, {}>", v),
            FlowType::Enum { name, type_args } => {
                if type_args.is_empty() {
                    write!(f, "{}", name)
                } else {
                    let args: Vec<String> = type_args.iter().map(|a| a.to_string()).collect();
                    write!(f, "{}<{}>", name, args.join(", "))
                }
            }
            FlowType::Record(name) => write!(f, "{}", name),
            FlowType::RecordInst { name, type_args } => {
                let args: Vec<String> = type_args.iter().map(|a| a.to_string()).collect();
                write!(f, "{}<{}>", name, args.join(", "))
            }
            FlowType::Fn { params, ret } => {
                let ps: Vec<String> = params.iter().map(|p| p.to_string()).collect();
                write!(f, "({}) -> {}", ps.join(", "), ret)
            }
            FlowType::Var(name) => write!(f, "{}", name),
        }
    }
}
