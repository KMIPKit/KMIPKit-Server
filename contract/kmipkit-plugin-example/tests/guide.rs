//! The guide for authors, `docs/plugin-author.md`, and the example it shows.

/// The text without the space at the ends of its lines.
fn lines(text: &str) -> String {
    text.lines()
        .map(|line| format!("{}\n", line.trim()))
        .collect()
}

#[test]
fn the_code_of_the_guide_is_that_of_the_example() {
    let source = lines(include_str!("../src/main.rs"));
    let guide = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/plugin-author.md");
    let guide = lines(&std::fs::read_to_string(guide).unwrap());
    let blocks: Vec<_> = guide.split("```rust\n").skip(1).collect();
    assert!(blocks.len() > 5);
    for block in blocks {
        let (block, _) = block.split_once("```").unwrap();
        assert!(source.contains(block), "{block}");
    }
}
