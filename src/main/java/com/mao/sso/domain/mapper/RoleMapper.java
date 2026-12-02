package com.mao.sso.domain.mapper;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import com.mao.sso.domain.account.Role;

/// 角色持久化接口（SQL 定义见 `resources/mapper/RoleMapper.xml`）
@Mapper
public interface RoleMapper {

	Optional<Role> findById(@Param("id") Integer id);

	Optional<Role> findByCode(@Param("code") String code);

	/// 按 ID 批量查询（替代 N+1 的逐个 findById）
	List<Role> findByIds(@Param("ids") Collection<Integer> ids);

	/// 按 code 批量查询（替代 N+1 的逐个 findByCode）
	List<Role> findByCodes(@Param("codes") Collection<String> codes);

	List<Role> findAll();

	long count();

	int insert(Role role);

}
